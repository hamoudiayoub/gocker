//go:build integration && linux

package integration

// Phase 3: -u/--user and the image config's User. init resolves the user
// against the container's /etc/passwd and /etc/group (internal/user), adds
// HOME=<home> when the environment has no HOME, and switches identity right
// before execve; with --init it stays root and starts the program as the
// user. Unknown users and groups fail with exit 125 and Docker's message.

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	usPasswd = "# test users\n" +
		"root:x:0:0:root:/root:/bin/sh\n" +
		"alice:x:1000:1000:Alice:/home/alice:/bin/sh\n" +
		"bob:x:1001:1001::/home/bob:/bin/sh\n"
	usGroup = "root:x:0:root\n" +
		"staff:x:50:alice\n" +
		"alice:x:1000:\n" +
		"bob:x:1001:\n"
)

// usWriteEtc writes usPasswd and usGroup to <rootfs>/etc.
func usWriteEtc(t *testing.T, rootfs string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(rootfs, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"passwd": usPasswd, "group": usGroup} {
		if err := os.WriteFile(filepath.Join(rootfs, "etc", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// usCopyProbe copies the probe to <rootfs>/<rel> with mode perm (owned by
// root: the tests run as root).
func usCopyProbe(t *testing.T, rootfs, rel string, perm os.FileMode) {
	t.Helper()
	dst := filepath.Join(rootfs, rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(probeBin, dst, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, perm); err != nil { // umask-proof
		t.Fatal(err)
	}
}

// usHome returns the HOME lines of `probe env` output.
func usHome(stdout string) []string {
	var out []string
	for _, l := range lines(stdout) {
		if strings.HasPrefix(l, "HOME=") {
			out = append(out, l)
		}
	}
	return out
}

// usCheckRun runs the probe with flags and checks its id and HOME: `probe
// id` must print wantID and `probe env` exactly one HOME, wantHome.
func usCheckRun(t *testing.T, e *env, flags []string, wantID, wantHome string) {
	t.Helper()
	r := e.runProbe(flags, "id")
	if got := strings.TrimSpace(r.stdout); r.code != 0 || got != wantID {
		t.Errorf("flags %q: want %q and exit 0\n%s", flags, wantID, r)
	}
	r = e.runProbe(flags, "env")
	if got := usHome(r.stdout); r.code != 0 || len(got) != 1 || got[0] != wantHome {
		t.Errorf("flags %q: want exactly %q in the environment, got %q\n%s", flags, wantHome, got, r)
	}
}

// Without -u the program runs as root with HOME=/root, with or without
// /etc/passwd; a uid without passwd entry gets gid 0 and HOME=/.
func TestUserDefaultsWithoutPasswd(t *testing.T) {
	e := newEnv(t) // the rootfs holds only /probe
	usCheckRun(t, e, nil, "uid=0 gid=0 groups=0", "HOME=/root")
	usCheckRun(t, e, []string{"-u", "0"}, "uid=0 gid=0 groups=0", "HOME=/root")
	usCheckRun(t, e, []string{"-u", "1000"}, "uid=1000 gid=0 groups=0", "HOME=/")
	usCheckRun(t, e, []string{"--user", "1000:2000"}, "uid=1000 gid=2000 groups=2000", "HOME=/")
	usCheckRun(t, e, []string{"--init", "-u", "1000"}, "uid=1000 gid=0 groups=0", "HOME=/")
}

func TestUserResolution(t *testing.T) {
	e := newEnv(t)
	usWriteEtc(t, e.rootfs)
	tests := []struct {
		flags    []string
		wantID   string
		wantHome string
	}{
		{nil, "uid=0 gid=0 groups=0", "HOME=/root"},
		{[]string{"-u", "root"}, "uid=0 gid=0 groups=0", "HOME=/root"},
		// By name: primary group plus the groups listing the name.
		{[]string{"-u", "alice"}, "uid=1000 gid=1000 groups=50,1000", "HOME=/home/alice"},
		// A uid with a passwd entry is that user.
		{[]string{"-u", "1000"}, "uid=1000 gid=1000 groups=50,1000", "HOME=/home/alice"},
		// An explicit group replaces the primary and supplementary groups.
		{[]string{"-u", "alice:staff"}, "uid=1000 gid=50 groups=50", "HOME=/home/alice"},
		{[]string{"-u", "alice:7"}, "uid=1000 gid=7 groups=7", "HOME=/home/alice"},
		{[]string{"-u", "1001:staff"}, "uid=1001 gid=50 groups=50", "HOME=/home/bob"},
		{[]string{"-u", "bob"}, "uid=1001 gid=1001 groups=1001", "HOME=/home/bob"},
		// An explicit HOME is kept.
		{[]string{"-u", "alice", "-e", "HOME=/x"}, "uid=1000 gid=1000 groups=50,1000", "HOME=/x"},
		{[]string{"-e", "HOME=/x"}, "uid=0 gid=0 groups=0", "HOME=/x"},
		// --init: init stays root, the program runs as the user, same HOME.
		{[]string{"--init", "-u", "alice"}, "uid=1000 gid=1000 groups=50,1000", "HOME=/home/alice"},
		{[]string{"--init", "-u", "alice:staff"}, "uid=1000 gid=50 groups=50", "HOME=/home/alice"},
		{[]string{"--init", "-u", "alice", "-e", "HOME=/x"}, "uid=1000 gid=1000 groups=50,1000", "HOME=/x"},
	}
	for _, tt := range tests {
		usCheckRun(t, e, tt.flags, tt.wantID, tt.wantHome)
	}
}

// Unknown users and groups: exit 125 with Docker's message, nothing run.
func TestUserUnknown(t *testing.T) {
	e := newEnv(t)
	usWriteEtc(t, e.rootfs)
	tests := []struct {
		user string
		want string
	}{
		{"nobody2", "unable to find user nobody2: no matching entries in passwd file"},
		{"alice:nogroup", "unable to find group nogroup: no matching entries in group file"},
		{"4294967295", "uids and gids must be in range"},
	}
	for _, tt := range tests {
		for _, flags := range [][]string{{"-u", tt.user}, {"--init", "-u", tt.user}} {
			r := e.runProbe(flags, "id")
			if r.code != 125 || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("flags %q: want exit 125 and %q on stderr\n%s", flags, tt.want, r)
			}
			if r.stdout != "" {
				t.Errorf("flags %q: the program must not run\n%s", flags, r)
			}
		}
	}
	// Without /etc/passwd, a name cannot be resolved either.
	bare := newEnv(t)
	if r := bare.runProbe([]string{"-u", "alice"}, "id"); r.code != 125 ||
		!strings.Contains(r.stderr, "unable to find user alice: no matching entries in passwd file") {
		t.Errorf("no /etc/passwd: want exit 125 and the passwd message\n%s", r)
	}
}

// The identity is the real one: file permissions apply.
func TestUserFilePermissions(t *testing.T) {
	e := newEnv(t)
	usWriteEtc(t, e.rootfs)
	secret := filepath.Join(e.rootfs, "secret")
	if err := os.WriteFile(secret, []byte("top secret\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(e.rootfs, "home", "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, 1000, 1000); err != nil {
		t.Fatal(err)
	}

	if r := e.runProbe(nil, "cat", "/secret"); r.code != 0 || r.stdout != "top secret\n" {
		t.Errorf("root must read /secret\n%s", r)
	}
	for _, flags := range [][]string{{"-u", "alice"}, {"--init", "-u", "alice"}} {
		r := e.runProbe(flags, "cat", "/secret")
		if r.code == 0 || strings.Contains(r.stdout, "secret") || !strings.Contains(r.stderr, "permission denied") {
			t.Errorf("flags %q: reading a 0700 root file must fail with permission denied\n%s", flags, r)
		}
		if r := e.runProbe(flags, "write", "/forbidden", "x"); r.code == 0 {
			t.Errorf("flags %q: writing to / (root's) must fail\n%s", flags, r)
		}
		if r := e.runProbe(flags, "write", "/home/alice/notes", "x"); r.code != 0 {
			t.Errorf("flags %q: writing to alice's own home must work\n%s", flags, r)
		}
	}
	if _, err := os.Stat(filepath.Join(e.rootfs, "forbidden")); err == nil {
		t.Error("alice created /forbidden")
	}
	fi, err := os.Stat(filepath.Join(home, "notes"))
	if err != nil {
		t.Fatal(err)
	}
	if st := usOwner(fi); st != [2]uint32{1000, 1000} {
		t.Errorf("/home/alice/notes is owned by %d:%d, want 1000:1000", st[0], st[1])
	}
}

// A program only root may execute: 126 as alice, absolute or found in
// PATH; the PATH lookup skips it for a later match like execvp(3).
func TestUserNotExecutable(t *testing.T) {
	e := newEnv(t)
	usWriteEtc(t, e.rootfs)
	usCopyProbe(t, e.rootfs, "rootonly", 0o700)
	usCopyProbe(t, e.rootfs, "a/tool", 0o700)
	usCopyProbe(t, e.rootfs, "b/tool", 0o755)

	if r := e.gocker("", "run", "--rootfs", e.rootfs, "/rootonly", "id"); r.code != 0 || strings.TrimSpace(r.stdout) != "uid=0 gid=0 groups=0" {
		t.Errorf("root must run /rootonly\n%s", r)
	}
	for _, flags := range [][]string{{"-u", "alice"}, {"--init", "-u", "alice"}} {
		for _, cmd := range []string{"/rootonly", "rootonly"} {
			args := append([]string{"run", "--rootfs", e.rootfs, "-e", "PATH=/"}, flags...)
			r := e.gocker("", append(args, cmd, "id")...)
			if r.code != 126 || r.stdout != "" {
				t.Errorf("flags %q, %s: want exit 126 and no output\n%s", flags, cmd, r)
			}
		}
		// /a/tool comes first in PATH but only root may run it.
		args := append([]string{"run", "--rootfs", e.rootfs, "-e", "PATH=/a:/b"}, flags...)
		r := e.gocker("", append(args, "tool", "id")...)
		if r.code != 0 || strings.TrimSpace(r.stdout) != "uid=1000 gid=1000 groups=50,1000" {
			t.Errorf("flags %q: want /b/tool to run as alice\n%s", flags, r)
		}
	}
}

// The image config's User applies unless -u overrides it.
func TestUserFromImage(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	layer := append(probeLayer(),
		itFile{Name: "etc", Type: tar.TypeDir},
		itFile{Name: "etc/passwd", Body: usPasswd},
		itFile{Name: "etc/group", Body: usGroup},
	)
	ref := reg.push("user/alice", "1", itImage{
		Layers: [][]itFile{layer},
		Config: itConfig{User: "alice", Cmd: []string{"/probe", "id"}},
	})

	r := e.gocker("", "run", "--rm", ref)
	if got := strings.TrimSpace(r.stdout); r.code != 0 || got != "uid=1000 gid=1000 groups=50,1000" {
		t.Errorf("image User alice: want alice's ids\n%s", r)
	}
	r = e.gocker("", "run", "--rm", ref, "/probe", "env")
	if got := usHome(r.stdout); r.code != 0 || len(got) != 1 || got[0] != "HOME=/home/alice" {
		t.Errorf("image User alice: want HOME=/home/alice, got %q\n%s", got, r)
	}
	for _, tt := range []struct{ user, want string }{
		{"bob", "uid=1001 gid=1001 groups=1001"},
		{"0", "uid=0 gid=0 groups=0"},
		{"alice:staff", "uid=1000 gid=50 groups=50"},
	} {
		r := e.gocker("", "run", "--rm", "-u", tt.user, ref)
		if got := strings.TrimSpace(r.stdout); r.code != 0 || got != tt.want {
			t.Errorf("-u %s over image User alice: want %q\n%s", tt.user, tt.want, r)
		}
	}

	// An image whose User does not exist fails like -u would.
	bad := reg.push("user/ghost", "1", itImage{
		Layers: [][]itFile{layer},
		Config: itConfig{User: "ghost", Cmd: []string{"/probe", "id"}},
	})
	r = e.gocker("", "run", "--rm", bad)
	if r.code != 125 || !strings.Contains(r.stderr, "unable to find user ghost: no matching entries in passwd file") {
		t.Errorf("image User ghost: want exit 125 and the passwd message\n%s", r)
	}
}

// usOwner returns the uid and gid owning fi.
func usOwner(fi os.FileInfo) [2]uint32 {
	st := fi.Sys().(*syscall.Stat_t)
	return [2]uint32{st.Uid, st.Gid}
}
