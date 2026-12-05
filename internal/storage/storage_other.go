//go:build !linux

package storage

import (
	"archive/tar"
	"errors"
	"io"
)

var errUnsupported = errors.New("storage: only supported on Linux")

func applyLayer(dir string, tr *tar.Reader) error                         { return errUnsupported }
func renameNoReplace(oldpath, newpath string) error                       { return errUnsupported }
func (s *Store) prepareRootfs(id string, lowers []string) (string, error) { return "", errUnsupported }
func (s *Store) unmountRootfs(id string) error                            { return errUnsupported }
func (s *Store) removeRootfs(id string) error                             { return errUnsupported }

// DiffTar is only supported on Linux.
func (s *Store) DiffTar(id string, w io.Writer) (int, error) { return 0, errUnsupported }
