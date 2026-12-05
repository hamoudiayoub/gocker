package storage

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"
	"golang.org/x/sys/unix"
)

// OCI whiteout names (image-spec layer.md).
const (
	whiteoutPrefix     = ".wh."
	whiteoutMetaPrefix = ".wh..wh."
	whiteoutOpaque     = ".wh..wh..opq"
)

// OverlayFS attributes.
const (
	overlayXattrPrefix = "trusted.overlay."
	opaqueXattr        = "trusted.overlay.opaque"
)

// paxXattrPrefix introduces an extended attribute in a PAX record.
const paxXattrPrefix = "SCHILY.xattr."

// extractor applies the entries of one layer archive to root, a private
// directory nobody else writes to while it runs.
type extractor struct {
	root     string
	rootSeen bool
	// dirTimes holds the times of every directory entry, applied once the
	// whole archive is extracted (creating a child changes a directory's
	// mtime). dirOrder keeps them in archive order.
	dirTimes map[string][2]unix.Timespec
	dirOrder []string
	// aufsMeta lists the top-level AUFS metadata directories (".wh..wh.plnk"
	// holds hard link targets): extracted like any directory so that links
	// into them resolve, then deleted once the archive is done.
	aufsMeta map[string]bool
}

// applyLayer extracts the tar stream tr into dir, an empty directory.
func applyLayer(dir string, tr *tar.Reader) error {
	x := &extractor{root: filepath.Clean(dir), dirTimes: map[string][2]unix.Timespec{}, aufsMeta: map[string]bool{}}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, tar.ErrInsecurePath) && hdr != nil {
			// GODEBUG=tarinsecurepath=0: names are confined below anyway.
			err = nil
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if err := x.entry(hdr, tr); err != nil {
			return fmt.Errorf("%q: %w", hdr.Name, err)
		}
	}
	for top := range x.aufsMeta {
		if err := removeAll(filepath.Join(x.root, top)); err != nil {
			return err
		}
	}
	if !x.rootSeen {
		// os.MkdirTemp made the directory 0700; it becomes the image's "/".
		if err := unix.Chmod(x.root, 0o755); err != nil {
			return fmt.Errorf("chmod %s: %w", x.root, err)
		}
	}
	return x.applyDirTimes()
}

// entry applies one archive entry.
func (x *extractor) entry(hdr *tar.Header, r io.Reader) error {
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return nil
	}
	// Clean as if the layer were "/": "../x", "./x" and "/x" all name <layer>/x.
	name := path.Clean("/" + hdr.Name)
	if name == "/" {
		if hdr.Typeflag != tar.TypeDir {
			return errors.New("the root of the layer is not a directory")
		}
		x.rootSeen = true
		return x.dir(x.root, hdr)
	}
	base := path.Base(name)
	top, _, _ := strings.Cut(name[1:], "/")
	aufs := strings.HasPrefix(top, whiteoutMetaPrefix) && name != "/"+whiteoutOpaque
	if aufs {
		x.aufsMeta[top] = true
	}
	parent, err := x.mkdirParents(path.Dir(name))
	if err != nil {
		return err
	}
	if strings.HasPrefix(base, whiteoutPrefix) && !aufs {
		return x.whiteout(parent, base, hdr)
	}
	p := filepath.Join(parent, base)
	switch hdr.Typeflag {
	case tar.TypeDir:
		return x.dir(p, hdr)
	case tar.TypeReg, tar.TypeCont, tar.TypeGNUSparse:
		return x.file(p, hdr, r)
	case tar.TypeSymlink:
		return x.symlink(p, hdr)
	case tar.TypeLink:
		return x.hardlink(p, hdr)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return x.node(p, hdr)
	default:
		return fmt.Errorf("unsupported tar entry type %q", hdr.Typeflag)
	}
}

// mkdirParents resolves dir (a cleaned absolute path inside the layer) to a
// host path below x.root, following symlinks as if x.root were "/", and
// creates the missing directories (root-owned, 0755) like tar does.
func (x *extractor) mkdirParents(dir string) (string, error) {
	p, err := securejoin.SecureJoin(x.root, dir)
	if err != nil {
		return "", fmt.Errorf("resolve %s in layer: %w", dir, err)
	}
	rel, err := filepath.Rel(x.root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("%s resolves outside the layer", dir)
	}
	cur := x.root
	for _, c := range strings.Split(rel, "/") {
		if c == "." || c == "" {
			continue
		}
		cur = filepath.Join(cur, c)
		err := unix.Mkdir(cur, 0o755)
		switch {
		case err == nil:
			// Ignore the umask: other users of the container must traverse it.
			if err := unix.Chmod(cur, 0o755); err != nil {
				return "", fmt.Errorf("chmod %s: %w", cur, err)
			}
		case errors.Is(err, unix.EEXIST):
			// SecureJoin resolved every existing component, so this is
			// not a symlink unless it is not a directory at all.
			fi, err := os.Lstat(cur)
			if err != nil {
				return "", err
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("parent %s is not a directory", cur)
			}
		default:
			return "", fmt.Errorf("mkdir %s: %w", cur, err)
		}
	}
	return p, nil
}

// whiteout converts the OCI whiteout base (".wh.<name>" or ".wh..wh..opq")
// found in the directory parent to its OverlayFS form.
func (x *extractor) whiteout(parent, base string, hdr *tar.Header) error {
	if base == whiteoutOpaque {
		if err := unix.Lsetxattr(parent, opaqueXattr, []byte("y"), 0); err != nil {
			return fmt.Errorf("set %s on %s: %w", opaqueXattr, parent, err)
		}
		return nil
	}
	if strings.HasPrefix(base, whiteoutMetaPrefix) {
		return nil // AUFS metadata (.wh..wh.plnk, .wh..wh.aufs...)
	}
	name := strings.TrimPrefix(base, whiteoutPrefix)
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid whiteout %q", base)
	}
	p := filepath.Join(parent, name)
	if err := clearPath(p); err != nil {
		return err
	}
	if err := unix.Mknod(p, unix.S_IFCHR, 0); err != nil {
		return fmt.Errorf("mknod whiteout %s: %w", p, err)
	}
	if err := unix.Lchown(p, hdr.Uid, hdr.Gid); err != nil {
		return fmt.Errorf("lchown %s: %w", p, err)
	}
	return nil
}

// dir creates directory p or, if one is already there, updates it.
func (x *extractor) dir(p string, hdr *tar.Header) error {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		if err := clearPath(p); err != nil {
			return err
		}
		if err := unix.Mkdir(p, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", p, err)
		}
	}
	if err := setOwnerMode(p, hdr); err != nil {
		return err
	}
	if err := setXattrs(p, hdr, unix.Lsetxattr); err != nil {
		return err
	}
	if _, seen := x.dirTimes[p]; !seen {
		x.dirOrder = append(x.dirOrder, p)
	}
	x.dirTimes[p] = timespecs(hdr)
	return nil
}

// file creates the regular file p with the entry's content.
func (x *extractor) file(p string, hdr *tar.Header, r io.Reader) error {
	if err := clearPath(p); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", p, err)
	}
	err = func() error {
		if _, err := io.Copy(f, r); err != nil {
			return fmt.Errorf("write %s: %w", p, err)
		}
		fd := int(f.Fd())
		// chown clears setuid/setgid and file capabilities: owner first,
		// then the exact mode, then the extended attributes.
		if err := unix.Fchown(fd, hdr.Uid, hdr.Gid); err != nil {
			return fmt.Errorf("chown %s: %w", p, err)
		}
		if err := unix.Fchmod(fd, modeBits(hdr)); err != nil {
			return fmt.Errorf("chmod %s: %w", p, err)
		}
		return setXattrs(p, hdr, func(_ string, key string, val []byte, flags int) error {
			return unix.Fsetxattr(fd, key, val, flags)
		})
	}()
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("close %s: %w", p, cerr)
	}
	if err != nil {
		return err
	}
	return setTimes(p, hdr)
}

// symlink creates the symbolic link p. Its target is stored verbatim: it is
// only ever resolved inside the container (or by SecureJoin).
func (x *extractor) symlink(p string, hdr *tar.Header) error {
	if err := clearPath(p); err != nil {
		return err
	}
	if err := unix.Symlink(hdr.Linkname, p); err != nil {
		return fmt.Errorf("symlink %s: %w", p, err)
	}
	if err := unix.Lchown(p, hdr.Uid, hdr.Gid); err != nil {
		return fmt.Errorf("lchown %s: %w", p, err)
	}
	if err := setXattrs(p, hdr, unix.Lsetxattr); err != nil {
		return err
	}
	return setTimes(p, hdr)
}

// hardlink links p to the entry's target, an earlier entry of the same
// layer resolved like any other name (never outside the layer).
func (x *extractor) hardlink(p string, hdr *tar.Header) error {
	tname := path.Clean("/" + hdr.Linkname)
	if tname == "/" {
		return fmt.Errorf("hard link to the layer root %q", hdr.Linkname)
	}
	tparent, err := securejoin.SecureJoin(x.root, path.Dir(tname))
	if err != nil {
		return fmt.Errorf("resolve hard link target %q: %w", hdr.Linkname, err)
	}
	target := filepath.Join(tparent, path.Base(tname))
	tfi, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("hard link target %q is not in the layer: %w", hdr.Linkname, err)
	}
	if tfi.IsDir() {
		return fmt.Errorf("hard link target %q is a directory", hdr.Linkname)
	}
	if fi, err := os.Lstat(p); err == nil && os.SameFile(fi, tfi) {
		return nil // already linked (or a link to itself)
	}
	if err := clearPath(p); err != nil {
		return err
	}
	// Flags 0: a symlink target is linked itself, never followed.
	if err := unix.Linkat(unix.AT_FDCWD, target, unix.AT_FDCWD, p, 0); err != nil {
		return fmt.Errorf("link %s to %s: %w", p, target, err)
	}
	return nil
}

// node creates a character device, block device or FIFO.
func (x *extractor) node(p string, hdr *tar.Header) error {
	if err := clearPath(p); err != nil {
		return err
	}
	var typ uint32
	switch hdr.Typeflag {
	case tar.TypeChar:
		typ = unix.S_IFCHR
	case tar.TypeBlock:
		typ = unix.S_IFBLK
	default:
		typ = unix.S_IFIFO
	}
	dev := unix.Mkdev(uint32(hdr.Devmajor), uint32(hdr.Devminor))
	if err := unix.Mknod(p, typ|modeBits(hdr), int(dev)); err != nil {
		return fmt.Errorf("mknod %s: %w", p, err)
	}
	if err := setOwnerMode(p, hdr); err != nil {
		return err
	}
	if err := setXattrs(p, hdr, unix.Lsetxattr); err != nil {
		return err
	}
	return setTimes(p, hdr)
}

// applyDirTimes sets the times of every directory entry, now that nothing
// is created in them any more.
func (x *extractor) applyDirTimes() error {
	for _, p := range x.dirOrder {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() {
			continue // replaced by a later entry
		}
		ts := x.dirTimes[p]
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, p, ts[:], unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fmt.Errorf("set times of %s: %w", p, err)
		}
	}
	return nil
}

// clearPath removes whatever is at p (a file, a symlink, a whole directory),
// without following a symlink at p.
func clearPath(p string) error {
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return removeAll(p)
}

// modeBits returns the permission, setuid, setgid and sticky bits of hdr.
func modeBits(hdr *tar.Header) uint32 { return uint32(hdr.Mode) & 0o7777 }

// setOwnerMode applies the owner, then the exact mode (chown clears the
// setuid and setgid bits) to p, which is not a symlink.
func setOwnerMode(p string, hdr *tar.Header) error {
	if err := unix.Lchown(p, hdr.Uid, hdr.Gid); err != nil {
		return fmt.Errorf("lchown %s: %w", p, err)
	}
	if err := unix.Chmod(p, modeBits(hdr)); err != nil {
		return fmt.Errorf("chmod %s: %w", p, err)
	}
	return nil
}

// setXattrs applies the extended attributes of the entry's PAX records
// ("SCHILY.xattr.<name>"), in name order, with set (Lsetxattr or an
// fd-based equivalent). See the package comment for what is skipped.
func setXattrs(p string, hdr *tar.Header, set func(path, key string, val []byte, flags int) error) error {
	keys := slices.Sorted(maps.Keys(hdr.PAXRecords))
	for _, k := range keys {
		name, ok := strings.CutPrefix(k, paxXattrPrefix)
		if !ok || name == "" || strings.HasPrefix(name, overlayXattrPrefix) {
			continue
		}
		err := set(p, name, []byte(hdr.PAXRecords[k]), 0)
		if err == nil {
			continue
		}
		if strings.HasPrefix(name, "security.") && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOTSUP)) {
			continue
		}
		return fmt.Errorf("set xattr %s on %s: %w", name, p, err)
	}
	return nil
}

// setTimes applies the entry's access and modification times to p without
// following a symlink.
func setTimes(p string, hdr *tar.Header) error {
	ts := timespecs(hdr)
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, p, ts[:], unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("set times of %s: %w", p, err)
	}
	return nil
}

// timespecs returns the atime and mtime of hdr; a missing atime is the
// mtime, a missing time is left unchanged.
func timespecs(hdr *tar.Header) [2]unix.Timespec {
	atime := hdr.AccessTime
	if atime.IsZero() {
		atime = hdr.ModTime
	}
	return [2]unix.Timespec{timespec(atime), timespec(hdr.ModTime)}
}

func timespec(t time.Time) unix.Timespec {
	if t.IsZero() {
		return unix.Timespec{Nsec: unix.UTIME_OMIT}
	}
	return unix.Timespec{Sec: t.Unix(), Nsec: int64(t.Nanosecond())}
}

// renameNoReplace renames the directory oldpath to newpath, failing with an
// error matching fs.ErrExist if newpath exists.
func renameNoReplace(oldpath, newpath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		// No RENAME_NOREPLACE on this filesystem or kernel: rename(2)
		// refuses a non-empty target, an empty one is equivalent.
		if _, serr := os.Lstat(newpath); serr == nil {
			return fs.ErrExist
		}
		err = unix.Rename(oldpath, newpath)
		if errors.Is(err, unix.ENOTEMPTY) {
			err = unix.EEXIST
		}
	}
	if errors.Is(err, unix.EEXIST) {
		return fs.ErrExist
	}
	if err != nil {
		return fmt.Errorf("rename %s to %s: %w", oldpath, newpath, err)
	}
	return nil
}
