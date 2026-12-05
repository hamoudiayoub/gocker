// Package container persists containers on disk: config.json (what was asked,
// written once) and state.json (current state, rewritten atomically under flock).
//
// Layout under the store directory (normally paths.ContainersDir()):
//
//	.lock            store-wide flock, serialises Create (name uniqueness)
//	<id>/config.json written once by Create
//	<id>/state.json  rewritten by UpdateState (temp file + fsync + rename)
//	<id>/lock        flock guarding state.json
//
// A container exists once both config.json and state.json are present: List
// and Resolve ignore half-created directories. Delete renames the directory
// to a hidden tombstone before removing it, so a concurrent writer can never
// recreate files under <id>/.
//
// It also offers small /proc helpers (ProcessStartTime, ProcessAlive,
// SignalProcess) used to detect PID reuse.
//
// PHASE 1 CONTRACT — owned by the "cli" track. The exported API below is relied
// on by internal/initproc and internal/cli; keep these signatures.
package container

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

	"github.com/hamoudiayoub/gocker/internal/lock"
	"github.com/hamoudiayoub/gocker/internal/types"
)

var (
	// ErrNotFound is returned when no container matches a reference.
	ErrNotFound = errors.New("no such container")
	// ErrAmbiguous is returned when an ID prefix matches several containers.
	ErrAmbiguous = errors.New("ambiguous container reference")
	// ErrNameInUse is returned by Create when the name is already taken.
	ErrNameInUse = errors.New("container name already in use")
)

const (
	configFile = "config.json"
	stateFile  = "state.json"
	lockFile   = "lock"
	storeLock  = ".lock"
	tombPrefix = ".removing-"
	// createPrefix names the hidden directory a container is assembled in
	// before it is renamed to <id>: a Create killed midway leaves no
	// half-created container behind, only a temporary directory that the
	// next Create removes.
	createPrefix = ".creating-"
	dirPerm      = 0o700
	idHexLength  = 64
)

var (
	idRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
)

// ValidID reports whether id is 64 lowercase hex characters.
func ValidID(id string) bool { return idRe.MatchString(id) }

// ValidName reports whether name matches ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Container pairs a container's immutable config with its current state.
type Container struct {
	Config *types.ContainerConfig
	State  *types.ContainerState
}

// Store reads and writes containers under one directory (normally paths.ContainersDir()).
type Store struct {
	dir string
}

// NewStore returns a store rooted at dir (created on first write).
func NewStore(dir string) *Store { return &Store{dir: dir} }

// NewID returns a random 64-character lowercase hex container ID.
func NewID() (string, error) {
	var b [idHexLength / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate container ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Store) containerDir(id string) string { return filepath.Join(s.dir, id) }

func (s *Store) checkID(id string) error {
	if !ValidID(id) {
		return fmt.Errorf("invalid container ID %q: want 64 lowercase hex characters", id)
	}
	return nil
}

// notFoundError reports a missing container while keeping the underlying
// cause, so that both errors.Is(err, ErrNotFound) and
// errors.Is(err, fs.ErrNotExist) hold.
type notFoundError struct {
	id  string
	err error
}

func (e *notFoundError) Error() string        { return ErrNotFound.Error() + ": " + e.id }
func (e *notFoundError) Is(target error) bool { return target == ErrNotFound }
func (e *notFoundError) Unwrap() error        { return e.err }

func notFound(id string, err error) error { return &notFoundError{id: id, err: err} }

// Create validates cfg (ID set, name unique), creates containers/<id>/ and
// writes config.json and state.json with Status created.
func (s *Store) Create(cfg *types.ContainerConfig) (*types.ContainerState, error) {
	if cfg == nil {
		return nil, errors.New("create container: nil config")
	}
	if err := s.checkID(cfg.ID); err != nil {
		return nil, fmt.Errorf("create container: %w", err)
	}
	if !ValidName(cfg.Name) {
		return nil, fmt.Errorf("create container: invalid name %q: must match %s", cfg.Name, nameRe)
	}
	if err := os.MkdirAll(s.dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create container store %s: %w", s.dir, err)
	}
	l, err := lock.Acquire(filepath.Join(s.dir, storeLock))
	if err != nil {
		return nil, fmt.Errorf("create container: %w", err)
	}
	defer l.Release()

	existing, err := s.List()
	if err != nil {
		return nil, fmt.Errorf("create container: %w", err)
	}
	for _, c := range existing {
		if c.Config.Name == cfg.Name {
			return nil, fmt.Errorf("%w: %q is used by container %s", ErrNameInUse, cfg.Name, c.Config.ShortID())
		}
	}

	// Leftovers of earlier Creates killed midway (the store lock serialises
	// Creates, so none of them is in progress) and of Deletes killed after
	// their rename.
	s.removeStaleTemps()

	dir := s.containerDir(cfg.ID)
	if _, err := os.Lstat(dir); err == nil {
		return nil, fmt.Errorf("create container dir: %s already exists", dir)
	}
	created := cfg.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	st := &types.ContainerState{
		ID:        cfg.ID,
		Name:      cfg.Name,
		Status:    types.StatusCreated,
		CreatedAt: created,
	}
	// Assemble the container in a hidden directory, then rename it into
	// place: <id>/ appears complete or not at all, even if gocker is killed.
	tmp, err := os.MkdirTemp(s.dir, createPrefix+cfg.ID[:12]+"-")
	if err != nil {
		return nil, fmt.Errorf("create container dir: %w", err)
	}
	fail := func(err error) (*types.ContainerState, error) {
		os.RemoveAll(tmp)
		return nil, fmt.Errorf("create container %s: %w", cfg.ID, err)
	}
	if err := os.Chmod(tmp, dirPerm); err != nil {
		return fail(err)
	}
	if err := writeJSONAtomic(tmp, configFile, cfg); err != nil {
		return fail(err)
	}
	if err := writeJSONAtomic(tmp, stateFile, st); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, dir); err != nil {
		return fail(err)
	}
	syncDir(s.dir)
	return st, nil
}

// staleTombAge is how old a Delete tombstone must be before Create removes
// it: younger ones may belong to a Delete still running in another process.
const staleTombAge = time.Minute

// removeStaleTemps removes hidden directories left by killed Creates and
// Deletes. Called with the store lock held.
func (s *Store) removeStaleTemps() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, createPrefix):
		case strings.HasPrefix(name, tombPrefix):
			if fi, err := e.Info(); err != nil || time.Since(fi.ModTime()) < staleTombAge {
				continue
			}
		default:
			continue
		}
		os.RemoveAll(filepath.Join(s.dir, name))
	}
}

// LoadConfig reads containers/<id>/config.json.
func (s *Store) LoadConfig(id string) (*types.ContainerConfig, error) {
	if err := s.checkID(id); err != nil {
		return nil, err
	}
	var cfg types.ContainerConfig
	if err := readJSON(filepath.Join(s.containerDir(id), configFile), &cfg); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id, err)
		}
		return nil, err
	}
	return &cfg, nil
}

// LoadState reads containers/<id>/state.json.
func (s *Store) LoadState(id string) (*types.ContainerState, error) {
	if err := s.checkID(id); err != nil {
		return nil, err
	}
	var st types.ContainerState
	if err := readJSON(filepath.Join(s.containerDir(id), stateFile), &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id, err)
		}
		return nil, err
	}
	return &st, nil
}

// UpdateState locks containers/<id>/lock, loads the state, applies fn and,
// if fn returns nil, writes the result atomically (temp file + rename).
// An error from fn is returned unchanged and nothing is written.
func (s *Store) UpdateState(id string, fn func(*types.ContainerState) error) (*types.ContainerState, error) {
	if err := s.checkID(id); err != nil {
		return nil, err
	}
	dir := s.containerDir(id)
	// lock.Acquire creates the lock file: make sure we never create it in a
	// directory that does not exist (open would fail with ENOENT anyway).
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id, err)
		}
		return nil, fmt.Errorf("update state of %s: %w", id, err)
	}
	l, err := lock.Acquire(filepath.Join(dir, lockFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id, err)
		}
		return nil, fmt.Errorf("update state of %s: %w", id, err)
	}
	defer l.Release()

	st, err := s.LoadState(id)
	if err != nil {
		return nil, err
	}
	if err := fn(st); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(dir, stateFile, st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id, err)
		}
		return nil, fmt.Errorf("update state of %s: %w", id, err)
	}
	return st, nil
}

// List returns every container, newest first. Directories that lack
// config.json or state.json (being created or removed) are skipped. A
// missing store directory yields an empty list.
func (s *Store) List() ([]Container, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("list containers in %s: %w", s.dir, err)
	}
	var out []Container
	for _, e := range entries {
		if !e.IsDir() || !ValidID(e.Name()) {
			continue
		}
		id := e.Name()
		cfg, err := s.LoadConfig(id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		st, err := s.LoadState(id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, Container{Config: cfg, State: st})
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := createdAt(out[i]), createdAt(out[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return out[i].Config.ID < out[j].Config.ID
	})
	return out, nil
}

func createdAt(c Container) time.Time {
	if !c.Config.CreatedAt.IsZero() {
		return c.Config.CreatedAt
	}
	return c.State.CreatedAt
}

// Resolve turns a full ID, a unique ID prefix or a name into a full ID.
// Lookup order: exact full ID, exact name, then unique ID prefix.
func (s *Store) Resolve(ref string) (string, error) {
	if ref == "" {
		return "", fmt.Errorf("%w: empty reference", ErrNotFound)
	}
	all, err := s.List()
	if err != nil {
		return "", err
	}
	for _, c := range all {
		if c.Config.ID == ref {
			return c.Config.ID, nil
		}
	}
	for _, c := range all {
		if c.Config.Name == ref {
			return c.Config.ID, nil
		}
	}
	var matches []string
	for _, c := range all {
		if strings.HasPrefix(c.Config.ID, ref) {
			matches = append(matches, c.Config.ID)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("%w: %s", ErrNotFound, ref)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("%w: %s matches %d containers", ErrAmbiguous, ref, len(matches))
	}
}

// Delete removes containers/<id>/ entirely. It takes the container lock,
// renames the directory to a hidden tombstone (so concurrent UpdateState
// calls fail with ErrNotFound instead of recreating files), then removes it.
func (s *Store) Delete(id string) error {
	if err := s.checkID(id); err != nil {
		return err
	}
	dir := s.containerDir(id)
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return notFound(id, err)
		}
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	l, err := lock.Acquire(filepath.Join(dir, lockFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return notFound(id, err)
		}
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	suffix, err := NewID()
	if err != nil {
		l.Release()
		return err
	}
	tomb := filepath.Join(s.dir, tombPrefix+id+"-"+suffix[:8])
	err = os.Rename(dir, tomb)
	l.Release()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return notFound(id, err)
		}
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	if err := os.RemoveAll(tomb); err != nil {
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	return nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

// writeJSONAtomic writes v to dir/name through a temp file in the same
// directory: write, fsync, rename, then fsync the directory. On failure the
// temp file is removed and dir/name is left untouched.
func writeJSONAtomic(dir, name string, v any) (err error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	data = append(data, '\n')
	// CreateTemp opens the file with mode 0600.
	f, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("fsync %s: %w", tmp, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("rename %s: %w", tmp, err)
	}
	syncDir(dir)
	return nil
}

// syncDir fsyncs a directory so a rename survives a crash. Best effort.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
