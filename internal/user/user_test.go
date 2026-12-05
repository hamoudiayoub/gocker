package user

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const testPasswd = `# comment
root:x:0:0:root:/root:/bin/sh

daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/sh
bob:x:1001:1001::/home/bob
carol:x:1002:100:::/bin/sh
short:x:1003
bad:x:abc:1000:::
neg:x:-5:0::/neg:
plus:x:+7:0::/plus:
big:x:4294967295:0::/big:
nfs:x:4294967294:4294967294::/nfs:
alice:x:2000:2000::/duplicate:/bin/sh
+::::::
-eve
:x:1500:1500::/noname:
   dave:x:1004:1004::/home/dave:/bin/sh
win:x:1005:1005::/home/win:/bin/sh` + "\r" + `
1234:x:1006:1006::/home/numeric:
nogid:x:1007:
nohome:x:1008:1008
`

const testGroup = `# groups
root:x:0:root
staff:x:50:alice,bob
users:x:100:
wheel:x:10: alice , carol ,,
alice:x:1000:alice
bad:x:notanumber:alice
short:x
other:x:60:bob,alice,
staff:x:51:alice
+:::
`

// newRoot creates a root directory with the given etc/passwd and etc/group
// (not created when "-").
func newRoot(t *testing.T, passwd, group string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"passwd": passwd, "group": group} {
		if content == "-" {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, "etc", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestResolve(t *testing.T) {
	root := newRoot(t, testPasswd, testGroup)
	rootUser := User{UID: 0, GID: 0, Groups: []int{0}, Home: "/root", Name: "root"}
	alice := User{UID: 1000, GID: 1000, Groups: []int{1000, 50, 10, 60, 51}, Home: "/home/alice", Name: "alice"}
	tests := []struct {
		spec string
		want User
	}{
		// Root: by default, by name, by uid; its own group is not repeated.
		{"", rootUser},
		{"root", rootUser},
		{"0", rootUser},
		{"+0", rootUser},
		// By name: the first entry wins; memberships in file order, without
		// duplicates (alice is listed in her own group 1000), from every
		// entry (two groups are named staff), with spaces around members.
		{"alice", alice},
		{"alice:", alice},
		{"1000", alice},
		{"bob", User{UID: 1001, GID: 1001, Groups: []int{1001, 50, 60}, Home: "/home/bob", Name: "bob"}},
		// Empty home field.
		{"carol", User{UID: 1002, GID: 100, Groups: []int{100, 10}, Home: "/", Name: "carol"}},
		// White space around the line, CRLF line ending.
		{"dave", User{UID: 1004, GID: 1004, Groups: []int{1004}, Home: "/home/dave", Name: "dave"}},
		{"win", User{UID: 1005, GID: 1005, Groups: []int{1005}, Home: "/home/win", Name: "win"}},
		// No home field at all.
		{"nohome", User{UID: 1008, GID: 1008, Groups: []int{1008}, Home: "/", Name: "nohome"}},
		// A numeric spec is a uid, even when a user has that name.
		{"1234", User{UID: 1234, GID: 0, Groups: []int{0}, Home: "/"}},
		// A uid without passwd entry: gid 0, home /, no name hence no groups.
		{"4242", User{UID: 4242, GID: 0, Groups: []int{0}, Home: "/"}},
		// Explicit group: by name (first entry), by gid (no entry needed);
		// the supplementary groups are only that group.
		{"alice:staff", User{UID: 1000, GID: 50, Groups: []int{50}, Home: "/home/alice", Name: "alice"}},
		{"alice:51", User{UID: 1000, GID: 51, Groups: []int{51}, Home: "/home/alice", Name: "alice"}},
		{"alice:9999", User{UID: 1000, GID: 9999, Groups: []int{9999}, Home: "/home/alice", Name: "alice"}},
		{"1000:1000", User{UID: 1000, GID: 1000, Groups: []int{1000}, Home: "/home/alice", Name: "alice"}},
		{"4242:staff", User{UID: 4242, GID: 50, Groups: []int{50}, Home: "/"}},
		{":staff", User{UID: 0, GID: 50, Groups: []int{50}, Home: "/root", Name: "root"}},
	}
	if maxID() == MaxID { // int is 64 bits
		// The largest valid id.
		top := int(maxID())
		nfs := User{UID: top, GID: top, Groups: []int{top}, Home: "/nfs", Name: "nfs"}
		tests = append(tests, []struct {
			spec string
			want User
		}{{"nfs", nfs}, {"4294967294", nfs}}...)
	}
	for _, tt := range tests {
		got, err := Resolve(tt.spec, root)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Resolve(%q) = %+v, %v; want %+v", tt.spec, got, err, tt.want)
		}
	}
}

func TestResolveErrors(t *testing.T) {
	root := newRoot(t, testPasswd, testGroup)
	tests := []struct {
		spec    string
		wantErr error // matched with errors.Is; nil: any error
		wantMsg string
	}{
		{"nobody2", ErrNoPasswdEntries, "unable to find user nobody2: no matching entries in passwd file"},
		// Malformed or NIS lines never match.
		{"short", ErrNoPasswdEntries, "unable to find user short"},
		{"bad", ErrNoPasswdEntries, ""},
		{"neg", ErrNoPasswdEntries, ""},
		{"plus", ErrNoPasswdEntries, ""},
		{"big", ErrNoPasswdEntries, ""},
		{"nogid", ErrNoPasswdEntries, ""},
		{"+", ErrNoPasswdEntries, ""},
		{"eve", ErrNoPasswdEntries, ""},
		{"alice:nogroup", ErrNoGroupEntries, "unable to find group nogroup: no matching entries in group file"},
		{"alice:bad", ErrNoGroupEntries, ""},
		{"alice:short", ErrNoGroupEntries, ""},
		{"4242:nogroup", ErrNoGroupEntries, ""},
		{"nobody2:staff", ErrNoPasswdEntries, "unable to find user nobody2"},
		// Ranges.
		{"4294967295", ErrRange, `invalid user "4294967295": uids and gids must be in range 0-` + strconv.FormatInt(maxID(), 10)},
		{"-1", ErrRange, ""},
		{"99999999999999999999999", ErrRange, ""},
		{"alice:-1", ErrRange, `invalid group "-1"`},
		{"alice:4294967295", ErrRange, ""},
		{"a:b:c", nil, `invalid user "a:b:c"`},
	}
	for _, tt := range tests {
		got, err := Resolve(tt.spec, root)
		if err == nil {
			t.Errorf("Resolve(%q) = %+v, want an error", tt.spec, got)
			continue
		}
		if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
			t.Errorf("Resolve(%q) error = %v, want %v", tt.spec, err, tt.wantErr)
		}
		if !strings.Contains(err.Error(), tt.wantMsg) {
			t.Errorf("Resolve(%q) error = %q, want it to contain %q", tt.spec, err, tt.wantMsg)
		}
	}
}

// Missing databases are empty: root and numeric ids still resolve.
func TestResolveMissingFiles(t *testing.T) {
	for _, tt := range []struct {
		name          string
		passwd, group string
	}{
		{"no etc files", "-", "-"},
		{"empty etc files", "", ""},
		{"only comments", "# nothing\n\n", "# nothing\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := newRoot(t, tt.passwd, tt.group)
			for spec, want := range map[string]User{
				"":          {UID: 0, GID: 0, Groups: []int{0}, Home: "/root"},
				"0":         {UID: 0, GID: 0, Groups: []int{0}, Home: "/root"},
				"1000":      {UID: 1000, GID: 0, Groups: []int{0}, Home: "/"},
				"1000:2000": {UID: 1000, GID: 2000, Groups: []int{2000}, Home: "/"},
				"0:0":       {UID: 0, GID: 0, Groups: []int{0}, Home: "/root"},
			} {
				got, err := Resolve(spec, root)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("Resolve(%q) = %+v, %v; want %+v", spec, got, err, want)
				}
			}
			if _, err := Resolve("alice", root); !errors.Is(err, ErrNoPasswdEntries) {
				t.Errorf("Resolve(alice) error = %v, want %v", err, ErrNoPasswdEntries)
			}
			if _, err := Resolve("0:staff", root); !errors.Is(err, ErrNoGroupEntries) {
				t.Errorf("Resolve(0:staff) error = %v, want %v", err, ErrNoGroupEntries)
			}
		})
	}
	// Without any etc directory either.
	if got, err := Resolve("", t.TempDir()); err != nil || got.UID != 0 || got.Home != "/root" {
		t.Errorf("Resolve in an empty root = %+v, %v", got, err)
	}
}

// A passwd entry without /etc/group: only the primary group.
func TestResolveNoGroupFile(t *testing.T) {
	root := newRoot(t, testPasswd, "-")
	got, err := Resolve("alice", root)
	want := User{UID: 1000, GID: 1000, Groups: []int{1000}, Home: "/home/alice", Name: "alice"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Resolve(alice) = %+v, %v; want %+v", got, err, want)
	}
	// The group file is not needed for an explicit gid either.
	if got, err := Resolve("alice:7", root); err != nil || got.GID != 7 {
		t.Errorf("Resolve(alice:7) = %+v, %v", got, err)
	}
}

// A passwd file without a root entry still gives root for an empty spec.
func TestResolveNoRootEntry(t *testing.T) {
	root := newRoot(t, "alice:x:1000:1000::/home/alice:/bin/sh\n", "wheel:x:10:root\n")
	got, err := Resolve("", root)
	want := User{UID: 0, GID: 0, Groups: []int{0}, Home: "/root"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Resolve(\"\") = %+v, %v; want %+v", got, err, want)
	}
}

// A database that cannot be read is an error, not an empty file.
func TestResolveUnreadable(t *testing.T) {
	root := newRoot(t, "-", "-")
	if err := os.Mkdir(filepath.Join(root, "etc", "passwd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve("", root); err == nil || !strings.Contains(err.Error(), "/etc/passwd") {
		t.Errorf("Resolve with a directory as passwd: error = %v, want a read error", err)
	}
	root = newRoot(t, testPasswd, "-")
	if err := os.Mkdir(filepath.Join(root, "etc", "group"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve("alice", root); err == nil || !strings.Contains(err.Error(), "/etc/group") {
		t.Errorf("Resolve with a directory as group: error = %v, want a read error", err)
	}
}

// Symlinks are resolved inside the root, never outside.
func TestResolveSymlinksStayInRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(root, "etc"), filepath.Join(root, "real"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "real", "passwd"), []byte("alice:x:1000:1000::/home/alice:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "group"), []byte("evil:x:66:alice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An absolute link is relative to the root; ".." stops at the root.
	if err := os.Symlink("/real/passwd", filepath.Join(root, "etc", "passwd")); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	if err := os.Symlink("../../outside/group", filepath.Join(root, "etc", "group")); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve("alice", root)
	want := User{UID: 1000, GID: 1000, Groups: []int{1000}, Home: "/home/alice", Name: "alice"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Resolve(alice) = %+v, %v; want %+v (group file outside the root must not be read)", got, err, want)
	}
}

// An over-long line is skipped; the lines around it still count.
func TestResolveLongLine(t *testing.T) {
	members := strings.Repeat("someone,", maxLine/8+1) + "alice"
	group := "huge:x:70:" + members + "\nstaff:x:50:alice\n"
	passwd := "alice:x:1000:1000::/home/alice:" + strings.Repeat("x", maxLine) + "\nbob:x:1001:1001::/home/bob:\n"
	root := newRoot(t, passwd, group)
	if _, err := Resolve("alice", root); !errors.Is(err, ErrNoPasswdEntries) {
		t.Errorf("Resolve(alice) error = %v: an over-long passwd line must be skipped", err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte("alice:x:1000:1000::/home/alice:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve("alice", root)
	if err != nil || !reflect.DeepEqual(got.Groups, []int{1000, 50}) {
		t.Errorf("Resolve(alice) = %+v, %v; want groups [1000 50]", got, err)
	}
	if got, err := Resolve("bob", newRoot(t, passwd, "-")); err != nil || got.UID != 1001 {
		t.Errorf("Resolve(bob) after an over-long line = %+v, %v", got, err)
	}
}

func TestScanLines(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"a", []string{"a"}},
		{"a\nb\n", []string{"a", "b"}},
		{"a\r\n\nb", []string{"a\r", "", "b"}},
		{strings.Repeat("y", 5000) + "\nz", []string{strings.Repeat("y", 5000), "z"}},
		{strings.Repeat("y", maxLine+1) + "\nz\n", []string{"z"}},
		{"z\n" + strings.Repeat("y", maxLine+1), []string{"z"}},
	}
	for _, tt := range tests {
		var got []string
		if err := scanLines(strings.NewReader(tt.in), func(l string) bool {
			got = append(got, l)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("scanLines(%.20q...) = %.60q, want %.60q", tt.in, got, tt.want)
		}
	}
	// Stops when fn returns false.
	n := 0
	scanLines(strings.NewReader("a\nb\nc\n"), func(string) bool { n++; return n < 2 })
	if n != 2 {
		t.Errorf("scanLines called fn %d times after it returned false, want 2", n)
	}
}

func TestParseLines(t *testing.T) {
	if e, ok := parsePasswdLine("u:x:1:2"); !ok || e != (passwdEntry{name: "u", uid: 1, gid: 2}) {
		t.Errorf("parsePasswdLine with 4 fields = %+v, %v", e, ok)
	}
	if e, ok := parsePasswdLine("u:x:1:2:gecos:/h:/bin/sh:extra"); !ok || e.home != "/h" {
		t.Errorf("parsePasswdLine with extra fields = %+v, %v", e, ok)
	}
	for _, line := range []string{"", "  ", "# u:x:1:2::/h:", "u:x:1", "u:x::2", "u:x:1:", ":x:1:2", "+u:x:1:2", "-u", "u:x:1:2x"} {
		if e, ok := parsePasswdLine(line); ok {
			t.Errorf("parsePasswdLine(%q) = %+v, want invalid", line, e)
		}
	}
	if g, ok := parseGroupLine("g:x:5"); !ok || g.gid != 5 || g.members != nil {
		t.Errorf("parseGroupLine without members = %+v, %v", g, ok)
	}
	if g, ok := parseGroupLine("g:x:5:a, b,,c ,"); !ok || !reflect.DeepEqual(g.members, []string{"a", "b", "c"}) {
		t.Errorf("parseGroupLine members = %+v, %v", g, ok)
	}
	for _, line := range []string{"", "#g:x:5:", "g:x", "g:x:", ":x:5:", "g:x:-5:", "g:x:4294967295:", "+g:x:5:"} {
		if g, ok := parseGroupLine(line); ok {
			t.Errorf("parseGroupLine(%q) = %+v, want invalid", line, g)
		}
	}
}

func TestIsNumeric(t *testing.T) {
	for s, want := range map[string]bool{
		"0": true, "1000": true, "+5": true, "-1": true, "99999999999999999999": true,
		"": false, "-": false, "+": false, "a1": false, "1a": false, "1 ": false, "0x10": false, "1e3": false,
	} {
		if got := isNumeric(s); got != want {
			t.Errorf("isNumeric(%q) = %v, want %v", s, got, want)
		}
	}
}
