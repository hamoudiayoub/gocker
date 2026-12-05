package storage

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// diffExcluded are files the runtime creates in every container as bind
// mount targets: left out of a committed layer when they are empty, like
// `docker commit` does.
var diffExcluded = map[string]bool{"etc/hosts": true, "etc/hostname": true, "etc/resolv.conf": true}

// DiffTar writes the writable layer of container id (its OverlayFS upper
// directory, the container stopped and unmounted) to w as an OCI layer: an
// uncompressed tar in which OverlayFS whiteouts (0/0 character devices)
// become ".wh.<name>" entries and opaque directories (trusted.overlay.opaque
// = "y") get a ".wh..wh..opq" entry. Owners, modes, times, hard links,
// devices and extended attributes (except trusted.overlay.*) are kept;
// sockets are skipped. Entries come in lexical order, so the same upper
// directory always gives the same tar (and DiffID). It returns the number of
// entries written: 0 means the container changed nothing.
func (s *Store) DiffTar(id string, w io.Writer) (int, error) {
	upper := filepath.Join(s.containerDir(id), "upper")
	if _, err := os.Lstat(upper); err != nil {
		return 0, fmt.Errorf("diff of container %s: %w", id, err)
	}
	tw := tar.NewWriter(w)
	links := map[uint64]string{} // inode → first name, for hard links
	count := 0
	err := filepath.WalkDir(upper, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(upper, p)
		if err != nil || rel == "." {
			return err
		}
		name := filepath.ToSlash(rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, _ := fi.Sys().(*syscall.Stat_t)
		mode := fi.Mode()

		if mode&fs.ModeCharDevice != 0 && st != nil && st.Rdev == 0 {
			count++
			return tw.WriteHeader(&tar.Header{
				Name: path.Join(path.Dir(name), ".wh."+path.Base(name)), Typeflag: tar.TypeReg,
				ModTime: fi.ModTime(), Format: tar.FormatPAX,
			})
		}
		if mode.IsRegular() && fi.Size() == 0 && diffExcluded[name] {
			return nil
		}
		if mode&fs.ModeSocket != 0 {
			return nil
		}

		link := ""
		if mode&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		hdr.Name = name
		if fi.IsDir() {
			hdr.Name += "/"
		}
		hdr.Format = tar.FormatPAX
		hdr.Uname, hdr.Gname = "", ""
		if st != nil {
			hdr.Uid, hdr.Gid = int(st.Uid), int(st.Gid)
			if mode.IsRegular() && st.Nlink > 1 {
				if first, ok := links[st.Ino]; ok {
					hdr.Typeflag, hdr.Linkname, hdr.Size = tar.TypeLink, first, 0
				} else {
					links[st.Ino] = name
				}
			}
			if mode&(fs.ModeDevice|fs.ModeCharDevice) != 0 {
				hdr.Devmajor, hdr.Devminor = int64(unix.Major(st.Rdev)), int64(unix.Minor(st.Rdev))
			}
		}
		opaque := false
		if xattrs, err := listXattrs(p); err == nil {
			for k, v := range xattrs {
				if strings.HasPrefix(k, "trusted.overlay.") {
					opaque = opaque || (k == "trusted.overlay.opaque" && v == "y")
					continue
				}
				if hdr.PAXRecords == nil {
					hdr.PAXRecords = map[string]string{}
				}
				hdr.PAXRecords["SCHILY.xattr."+k] = v
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		count++
		if hdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if opaque {
			count++
			return tw.WriteHeader(&tar.Header{
				Name: name + "/.wh..wh..opq", Typeflag: tar.TypeReg, ModTime: fi.ModTime(), Format: tar.FormatPAX,
			})
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("diff of container %s: %w", id, err)
	}
	return count, tw.Close()
}

// listXattrs returns the extended attributes of p (not following symlinks).
func listXattrs(p string) (map[string]string, error) {
	size, err := unix.Llistxattr(p, nil)
	if err != nil || size <= 0 {
		return nil, err
	}
	buf := make([]byte, size)
	if size, err = unix.Llistxattr(p, buf); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, k := range strings.Split(strings.TrimRight(string(buf[:size]), "\x00"), "\x00") {
		if k == "" {
			continue
		}
		vsize, err := unix.Lgetxattr(p, k, nil)
		if err != nil {
			continue
		}
		v := make([]byte, vsize)
		if vsize, err = unix.Lgetxattr(p, k, v); err != nil {
			continue
		}
		out[k] = string(v[:vsize])
	}
	return out, nil
}
