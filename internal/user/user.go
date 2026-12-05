// Package user resolves the user a container process runs as (the -u flag,
// or User in the image config) against the /etc/passwd and /etc/group of the
// container's root filesystem, with the rules of Docker and runc.
//
//	u, err := user.Resolve("alice:staff", "/") // inside the container, after pivot_root
//	// u.UID, u.GID, u.Groups (for setgroups), u.Home (for HOME), u.Name
//
// Spec forms, where a "numeric" part is an optionally signed decimal number:
//
//	""            root: uid 0, the passwd entry of uid 0 if any
//	"name"        the first passwd entry with that name (error if none)
//	"uid"         the first passwd entry with that uid; without one, the uid
//	              alone is still valid (gid 0, no name)
//	"user:group"  user as above, then group overrides the primary group:
//	              a gid (valid without a group entry) or a group name (the
//	              first group entry with that name, error if none)
//
// Results:
//
//   - UID, GID, Home and Name come from the matched passwd entry. Without
//     one, GID is 0 and Home is "/root" for uid 0 and "/" otherwise; an empty
//     home field gives "/" too.
//   - Groups is the list for setgroups(2). Without an explicit group it is
//     the primary GID followed by every group (from /etc/group, in file
//     order, without duplicates) that lists the user's passwd name as a
//     member; a uid with no passwd entry has no name, so only its primary
//     group. With an explicit group it is that group alone: like runc,
//     supplementary groups only come with the implicit form. Docker includes
//     the primary group since 20.10.18 (CVE-2022-36109) so that dropping it
//     with setgroups cannot bypass a "deny the group" permission.
//   - uids and gids are in 0..MaxID ((uid_t)-1 is reserved); a numeric spec
//     outside it is an error wrapping ErrRange.
//
// Errors read like Docker's: "unable to find user nobody2: no matching
// entries in passwd file" (wrapping ErrNoPasswdEntries) or "unable to find
// group staff: no matching entries in group file" (ErrNoGroupEntries).
//
// Files: a missing /etc/passwd or /etc/group is treated as empty; any other
// read error is returned. Blank lines, comments (#), NIS compat lines (+ or
// -) and malformed lines (too few fields, empty name, a uid or gid that is
// not a number in range, a line over 1 MiB) are skipped. Both files are
// opened with filepath-securejoin, so a symlink in a host-side root (Phase 5
// exec, tests) cannot point outside it.
//
// The package only reads files: switching identity is the caller's job
// (initproc, right before execve).
package user

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// MaxID is the largest valid uid or gid: (uid_t)-1 means "unchanged" to
// setresuid(2) and friends, so 2^32-2.
const MaxID = 1<<32 - 2

var (
	// ErrNoPasswdEntries is wrapped when a user name has no passwd entry.
	ErrNoPasswdEntries = errors.New("no matching entries in passwd file")
	// ErrNoGroupEntries is wrapped when a group name has no group entry.
	ErrNoGroupEntries = errors.New("no matching entries in group file")
	// ErrRange is wrapped when a numeric uid or gid is out of range.
	ErrRange = fmt.Errorf("uids and gids must be in range 0-%d", maxID())
)

// User is a resolved container user.
type User struct {
	UID int
	GID int
	// Groups are the supplementary groups to set with setgroups(2): see the
	// package comment. Never empty: the primary group is always included.
	Groups []int
	// Home is the home directory, used for HOME when the environment has none.
	Home string
	// Name is the passwd name, empty when the uid has no passwd entry.
	Name string
}

// Resolve resolves spec against root's etc/passwd and etc/group. root is a
// directory: "/" inside the container after pivot_root; "" means "/".
func Resolve(spec, root string) (User, error) {
	if root == "" {
		root = "/"
	}
	userPart, groupPart, _ := strings.Cut(spec, ":")
	if strings.Contains(groupPart, ":") {
		return User{}, fmt.Errorf("invalid user %q: want user[:group]", spec)
	}

	// The user, by name or uid.
	var (
		entry   passwdEntry
		matched bool
		err     error
	)
	switch {
	case userPart == "":
		entry, matched, err = findPasswd(root, func(e passwdEntry) bool { return e.uid == 0 })
	case isNumeric(userPart):
		uid, perr := parseID(userPart)
		if perr != nil {
			return User{}, fmt.Errorf("invalid user %q: %w", userPart, perr)
		}
		entry, matched, err = findPasswd(root, func(e passwdEntry) bool { return e.uid == uid })
		if err == nil && !matched {
			entry = passwdEntry{uid: uid}
		}
	default:
		entry, matched, err = findPasswd(root, func(e passwdEntry) bool { return e.name == userPart })
		if err == nil && !matched {
			return User{}, fmt.Errorf("unable to find user %s: %w", userPart, ErrNoPasswdEntries)
		}
	}
	if err != nil {
		return User{}, err
	}
	u := User{UID: entry.uid, GID: entry.gid, Home: entry.home}
	if matched {
		u.Name = entry.name
	}
	if u.Home == "" {
		u.Home = "/"
		if u.UID == 0 && !matched {
			u.Home = "/root"
		}
	}

	// The groups: an explicit one replaces the primary group and the
	// supplementary groups; otherwise the memberships by name are added.
	switch {
	case groupPart != "" && isNumeric(groupPart):
		gid, perr := parseID(groupPart)
		if perr != nil {
			return User{}, fmt.Errorf("invalid group %q: %w", groupPart, perr)
		}
		u.GID = gid
		u.Groups = []int{gid}
	case groupPart != "":
		g, found, err := findGroup(root, func(g groupEntry) bool { return g.name == groupPart })
		if err != nil {
			return User{}, err
		}
		if !found {
			return User{}, fmt.Errorf("unable to find group %s: %w", groupPart, ErrNoGroupEntries)
		}
		u.GID = g.gid
		u.Groups = []int{g.gid}
	default:
		u.Groups = []int{u.GID}
		if u.Name != "" {
			if err := eachGroup(root, func(g groupEntry) {
				if g.hasMember(u.Name) && !contains(u.Groups, g.gid) {
					u.Groups = append(u.Groups, g.gid)
				}
			}); err != nil {
				return User{}, err
			}
		}
	}
	return u, nil
}

// isNumeric reports whether s is an optionally signed decimal number: such a
// spec part is always a uid or gid, never a name (like runc).
func isNumeric(s string) bool {
	if s != "" && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseID parses a numeric uid or gid and checks its range.
func parseID(s string) (int, error) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 || v > maxID() {
		return 0, ErrRange
	}
	return int(v), nil
}

// maxID is MaxID, or less where int is 32 bits.
func maxID() int64 {
	return min(MaxID, int64(math.MaxInt))
}

func contains(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
