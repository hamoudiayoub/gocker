package user

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"
)

// Paths of the databases, relative to the root.
const (
	passwdFile = "etc/passwd"
	groupFile  = "etc/group"
)

// maxLine bounds a line of /etc/passwd or /etc/group; longer ones are
// skipped as malformed rather than read into memory.
const maxLine = 1 << 20

// passwdEntry is a parsed /etc/passwd line: name:password:uid:gid:gecos:home:shell.
type passwdEntry struct {
	name string
	uid  int
	gid  int
	home string
}

// groupEntry is a parsed /etc/group line: name:password:gid:member,member...
type groupEntry struct {
	name    string
	gid     int
	members []string
}

func (g groupEntry) hasMember(name string) bool {
	for _, m := range g.members {
		if m == name {
			return true
		}
	}
	return false
}

// findPasswd returns the first passwd entry of root that satisfies match.
func findPasswd(root string, match func(passwdEntry) bool) (passwdEntry, bool, error) {
	var found passwdEntry
	ok := false
	err := eachLine(root, passwdFile, func(line string) bool {
		e, valid := parsePasswdLine(line)
		if valid && match(e) {
			found, ok = e, true
			return false
		}
		return true
	})
	return found, ok, err
}

// findGroup returns the first group entry of root that satisfies match.
func findGroup(root string, match func(groupEntry) bool) (groupEntry, bool, error) {
	var found groupEntry
	ok := false
	err := eachLine(root, groupFile, func(line string) bool {
		g, valid := parseGroupLine(line)
		if valid && match(g) {
			found, ok = g, true
			return false
		}
		return true
	})
	return found, ok, err
}

// eachGroup calls fn for every valid group entry of root, in file order.
func eachGroup(root string, fn func(groupEntry)) error {
	return eachLine(root, groupFile, func(line string) bool {
		if g, valid := parseGroupLine(line); valid {
			fn(g)
		}
		return true
	})
}

// eachLine calls fn for every line of the file rel inside root until fn
// returns false. A missing file has no lines.
func eachLine(root, rel string, fn func(line string) bool) error {
	path, err := securejoin.SecureJoin(root, rel)
	if err != nil {
		return fmt.Errorf("resolve /%s in %s: %w", rel, root, err)
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open /%s: %w", rel, err)
	}
	defer f.Close()
	if err := scanLines(f, fn); err != nil {
		return fmt.Errorf("read /%s: %w", rel, err)
	}
	return nil
}

// scanLines calls fn for every line of r (without the line terminator)
// until fn returns false. Lines longer than maxLine are skipped.
func scanLines(r io.Reader, fn func(line string) bool) error {
	br := bufio.NewReader(r)
	var line []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				tooLong, line = true, line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // the same line goes on
		}
		if err != nil && err != io.EOF {
			return err
		}
		if !tooLong && len(line) > 0 && !fn(strings.TrimSuffix(string(line), "\n")) {
			return nil
		}
		if err == io.EOF {
			return nil
		}
		line, tooLong = line[:0], false
	}
}

// fields splits a database line into its colon-separated fields, or returns
// nil for a blank line, a comment or a NIS compat entry ("+", "+name",
// "-name"...). Surrounding white space is ignored.
func fields(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
		return nil
	}
	return strings.Split(line, ":")
}

// parsePasswdLine parses one /etc/passwd line. It needs at least the name,
// password, uid and gid fields, with a non-empty name and valid ids; the
// gecos, home and shell fields may be missing.
func parsePasswdLine(line string) (passwdEntry, bool) {
	f := fields(line)
	if len(f) < 4 || f[0] == "" {
		return passwdEntry{}, false
	}
	uid, err1 := parseField(f[2])
	gid, err2 := parseField(f[3])
	if err1 != nil || err2 != nil {
		return passwdEntry{}, false
	}
	e := passwdEntry{name: f[0], uid: uid, gid: gid}
	if len(f) > 5 {
		e.home = f[5]
	}
	return e, true
}

// parseGroupLine parses one /etc/group line. It needs at least the name,
// password and gid fields, with a non-empty name and a valid gid; the member
// list may be missing. Members are trimmed, empty ones dropped.
func parseGroupLine(line string) (groupEntry, bool) {
	f := fields(line)
	if len(f) < 3 || f[0] == "" {
		return groupEntry{}, false
	}
	gid, err := parseField(f[2])
	if err != nil {
		return groupEntry{}, false
	}
	g := groupEntry{name: f[0], gid: gid}
	if len(f) > 3 {
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.members = append(g.members, m)
			}
		}
	}
	return g, true
}

// parseField parses a uid or gid field: plain decimal digits in range.
func parseField(s string) (int, error) {
	if s == "" || s[0] == '+' || s[0] == '-' {
		return 0, strconv.ErrSyntax
	}
	return parseID(s)
}
