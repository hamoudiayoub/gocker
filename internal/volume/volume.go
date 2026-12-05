// Package volume parses -v specifications and manages named volumes:
//
//	<root>/volumes/<name>/_data        the directory bind-mounted into containers (0755)
//	<root>/volumes/<name>/volume.json  metadata: name and creation time
//
// A named volume is created on first use (Store.Resolve) or by `gocker
// volume create`, and outlives the containers that use it, until `gocker
// volume rm`.
//
// Concurrency: no lock is taken. Create builds the whole volume in a hidden
// temporary directory (<root>/volumes/.tmp-*) and renames it into place:
// renaming a directory onto an existing one fails, so concurrent creators
// of one name agree on a single volume and a reader never sees a
// half-created one. Remove renames the volume to a hidden tombstone
// (<root>/volumes/.removing-*) before deleting its data, so it disappears
// atomically. Remove refuses a volume mounted by any container stored
// under <root>/containers (running or not); a container created between
// that check and the rename is not seen, and fails to start because its
// source is gone.
//
// PHASE 5 CONTRACT — owned by the "volumes" track. internal/cli relies on
// the exported API below; keep these signatures.
package volume

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// ErrNotFound is returned (wrapped) for an unknown volume name.
var ErrNotFound = errors.New("no such volume")

// ErrInUse is returned (wrapped) by Remove when a container uses the volume.
var ErrInUse = errors.New("volume is in use")

// Volume is a named volume.
type Volume struct {
	Name string
	// Mountpoint is the host directory bind-mounted into containers.
	Mountpoint string
	CreatedAt  time.Time
}

const (
	volumesDirName = "volumes"
	dataDirName    = "_data"
	metaFileName   = "volume.json"
	tmpPrefix      = ".tmp-"
	tombPrefix     = ".removing-"
	// maxNameLen keeps <name> a valid file name.
	maxNameLen = 255
)

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// validName reports whether name is a valid volume name. Hidden entries of
// the volumes directory (temporary and tombstone directories) never are.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name)
}

func checkName(name string) error {
	if !validName(name) {
		return fmt.Errorf("invalid volume name %q: must match %s (at most %d characters)", name, nameRe, maxNameLen)
	}
	return nil
}

// ParseSpec parses a -v value: "/host/path:/container/path" or
// "name:/container/path", optionally followed by ":ro" or ":rw". Host paths
// must be absolute (relative ones are an error, not a volume name); names
// match [a-zA-Z0-9][a-zA-Z0-9_.-]*; the destination must be absolute and not "/".
// For a named volume Source is left empty (see Store.Resolve).
//
// Both paths are returned cleaned. The mode defaults to "rw". A spec with
// an empty part, more than three parts or an unknown mode is an error; a
// host path cannot contain ':'.
func ParseSpec(spec string) (types.VolumeMount, error) {
	var m types.VolumeMount
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return m, fmt.Errorf("invalid volume specification %q: want SRC:DST[:ro|rw]", spec)
	}
	for _, p := range parts {
		if p == "" {
			return m, fmt.Errorf("invalid volume specification %q: empty field", spec)
		}
	}
	src, dst := parts[0], parts[1]
	if len(parts) == 3 {
		switch parts[2] {
		case "ro":
			m.ReadOnly = true
		case "rw":
		default:
			return m, fmt.Errorf("invalid volume specification %q: unknown mode %q (want ro or rw)", spec, parts[2])
		}
	}

	switch {
	case strings.HasPrefix(src, "/"):
		m.Source = filepath.Clean(src)
	case validName(src):
		m.Name = src
	default:
		return m, fmt.Errorf("invalid volume specification %q: %q is neither a volume name "+
			"(%s) nor an absolute host path", spec, src, nameRe)
	}

	if !strings.HasPrefix(dst, "/") {
		return m, fmt.Errorf("invalid volume specification %q: destination %q is not an absolute path", spec, dst)
	}
	m.Destination = filepath.Clean(dst)
	if m.Destination == "/" {
		return m, fmt.Errorf("invalid volume specification %q: destination can't be '/'", spec)
	}
	return m, nil
}

// Store manages named volumes under one root.
type Store struct {
	root string
}

// New returns a store rooted at root (normally paths.Root()).
func New(root string) *Store {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	return &Store{root: root}
}

// Default returns the store for paths.Root().
func Default() *Store { return New(paths.Root()) }

func (s *Store) volumesDir() string           { return filepath.Join(s.root, volumesDirName) }
func (s *Store) volumeDir(name string) string { return filepath.Join(s.volumesDir(), name) }
func (s *Store) mountpoint(name string) string {
	return filepath.Join(s.volumeDir(name), dataDirName)
}

// Resolve fills m.Source: a named volume is created if missing and Source
// becomes its Mountpoint; a host path must exist and be a directory or a
// file (it is not created).
//
// A host path must be absolute and is cleaned; it may be a symlink (the
// mount follows it) and any non-directory counts as a file (sockets and
// device nodes too). The destination must be absolute and not "/".
func (s *Store) Resolve(m *types.VolumeMount) error {
	if m == nil {
		return errors.New("resolve volume: nil mount")
	}
	if !strings.HasPrefix(m.Destination, "/") || filepath.Clean(m.Destination) == "/" {
		return fmt.Errorf("resolve volume: invalid destination %q: want an absolute path other than /", m.Destination)
	}
	if m.Name != "" {
		v, err := s.Create(m.Name)
		if err != nil {
			return err
		}
		m.Source = v.Mountpoint
		return nil
	}
	if !filepath.IsAbs(m.Source) {
		return fmt.Errorf("resolve volume: bind source path %q is not absolute", m.Source)
	}
	src := filepath.Clean(m.Source)
	if _, err := os.Stat(src); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("bind source path does not exist: %s", src)
		}
		return fmt.Errorf("bind source path %s: %w", src, err)
	}
	m.Source = src
	return nil
}

// metadata is the content of volume.json.
type metadata struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

// Create creates the named volume (no error if it exists) and returns it.
// Anything else in its place (a file, a directory without _data) is an
// error.
func (s *Store) Create(name string) (*Volume, error) {
	if err := checkName(name); err != nil {
		return nil, fmt.Errorf("create volume: %w", err)
	}
	if v, err := s.Get(name); err == nil {
		return v, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	if err := os.MkdirAll(s.volumesDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create volume %s: %w", name, err)
	}
	tmp, err := os.MkdirTemp(s.volumesDir(), tmpPrefix)
	if err != nil {
		return nil, fmt.Errorf("create volume %s: %w", name, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			os.RemoveAll(tmp)
		}
	}()
	if err := s.fillVolumeDir(tmp, name); err != nil {
		return nil, fmt.Errorf("create volume %s: %w", name, err)
	}

	// Fails if anything is at this name already (os.Rename never replaces
	// a directory): if it is a volume, made by a concurrent Create, that
	// volume is returned.
	rerr := os.Rename(tmp, s.volumeDir(name))
	if rerr == nil {
		renamed = true
		syncDir(s.volumesDir())
	}
	v, err := s.Get(name)
	if err != nil {
		if rerr != nil && errors.Is(err, ErrNotFound) {
			err = fmt.Errorf("%s exists and is not a volume (%w)", s.volumeDir(name), rerr)
		}
		return nil, fmt.Errorf("create volume %s: %w", name, err)
	}
	return v, nil
}

// fillVolumeDir prepares a volume being created in dir: mode 0755, an
// empty _data directory (0755) and volume.json, synced.
func (s *Store) fillVolumeDir(dir, name string) error {
	// MkdirTemp creates 0700 and Mkdir is subject to the umask: chmod both.
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	data := filepath.Join(dir, dataDirName)
	if err := os.Mkdir(data, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(data, 0o755); err != nil {
		return err
	}
	meta, err := json.MarshalIndent(metadata{Name: name, CreatedAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", metaFileName, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, metaFileName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(meta, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir fsyncs a directory, best effort (durability of renames).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// Get returns the named volume or an error matching ErrNotFound.
//
// A volume is a directory <name> holding a _data directory. Its creation
// time comes from volume.json, or from the directory's modification time
// when the metadata is missing or unreadable.
func (s *Store) Get(name string) (*Volume, error) {
	if !validName(name) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	dir := s.volumeDir(name)
	fi, err := os.Lstat(dir)
	if err == nil && !fi.IsDir() {
		err = fs.ErrNotExist
	}
	if err == nil {
		var dfi fs.FileInfo
		if dfi, err = os.Lstat(filepath.Join(dir, dataDirName)); err == nil && !dfi.IsDir() {
			err = fmt.Errorf("%s is not a directory", filepath.Join(dir, dataDirName))
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return nil, fmt.Errorf("volume %s: %w", name, err)
	}

	created := fi.ModTime().UTC()
	if b, err := os.ReadFile(filepath.Join(dir, metaFileName)); err == nil {
		var m metadata
		if json.Unmarshal(b, &m) == nil && !m.CreatedAt.IsZero() {
			created = m.CreatedAt
		}
	}
	return &Volume{Name: name, Mountpoint: s.mountpoint(name), CreatedAt: created}, nil
}

// List returns every named volume, sorted by name.
func (s *Store) List() ([]Volume, error) {
	entries, err := os.ReadDir(s.volumesDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list volumes in %s: %w", s.volumesDir(), err)
	}
	var out []Volume
	for _, e := range entries {
		if !e.IsDir() || !validName(e.Name()) {
			continue // temporary, tombstone or foreign entries
		}
		v, err := s.Get(e.Name())
		if errors.Is(err, ErrNotFound) {
			continue // removed meanwhile, or not a volume
		}
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Remove deletes the named volume and its data. It fails with ErrInUse if a
// container (running or stopped, as listed in <root>/containers) mounts it,
// and with ErrNotFound if it does not exist.
func (s *Store) Remove(name string) error {
	v, err := s.Get(name)
	if err != nil {
		return fmt.Errorf("remove volume %s: %w", name, err)
	}
	users, err := s.users(v)
	if err != nil {
		return fmt.Errorf("remove volume %s: %w", name, err)
	}
	if len(users) > 0 {
		return fmt.Errorf("remove volume %s: %w - [%s]", name, ErrInUse, strings.Join(users, ", "))
	}

	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("remove volume %s: %w", name, err)
	}
	tomb := filepath.Join(s.volumesDir(), tombPrefix+hex.EncodeToString(b[:]))
	if err := os.Rename(s.volumeDir(name), tomb); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove volume %s: %w: %s", name, ErrNotFound, name)
		}
		return fmt.Errorf("remove volume %s: %w", name, err)
	}
	syncDir(s.volumesDir())
	if err := os.RemoveAll(tomb); err != nil {
		return fmt.Errorf("remove volume %s: delete its data in %s: %w", name, tomb, err)
	}
	return nil
}

// users returns the short IDs of the containers whose config mounts v, by
// name or by its mountpoint as a host path.
func (s *Store) users(v *Volume) ([]string, error) {
	list, err := container.NewStore(filepath.Join(s.root, "containers")).List()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range list {
		for _, m := range c.Config.Volumes {
			if m.Name == v.Name || (m.Source != "" && filepath.Clean(m.Source) == v.Mountpoint) {
				ids = append(ids, c.Config.ShortID())
				break
			}
		}
	}
	return ids, nil
}
