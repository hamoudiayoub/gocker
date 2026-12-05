//go:build integration && linux

package integration

// Phase 5: security. The container process gets Docker's 14 capabilities
// (effective, permitted and bounding; inheritable and ambient empty, like
// Docker since 20.10.14), adjusted by --cap-add / --cap-drop; a non-root
// user keeps only the bounding set; no_new_privs is set unless
// --security-opt no-new-privileges=false; the default seccomp filter
// (Seccomp: 2 in /proc/self/status) refuses mount, reboot, unshare,
// keyctl... with EPERM unless --security-opt seccomp=unconfined. With
// --init the program gets exactly the same, and init still reaps.

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	seZero     = "0000000000000000"
	seDocker14 = "00000000a80425fb" // Docker's 14 default capabilities
)

// seCaps runs `probe caps` with flags and returns its fields (CapInh,
// CapPrm, CapEff, CapBnd, CapAmb, NoNewPrivs, Seccomp).
func seCaps(t *testing.T, e *env, flags ...string) map[string]string {
	t.Helper()
	r := e.runProbe(flags, "caps")
	if r.code != 0 {
		t.Fatalf("flags %q: want exit 0\n%s", flags, r)
	}
	out := map[string]string{}
	for _, l := range lines(r.stdout) {
		k, v, _ := strings.Cut(l, " ")
		out[k] = v
	}
	return out
}

// seConfined is the expected `probe caps` output of a container process
// with effective and permitted sets eff and bounding set bnd, no_new_privs
// and the seccomp filter.
func seConfined(eff, bnd string) map[string]string {
	return map[string]string{
		"CapInh": seZero, "CapPrm": eff, "CapEff": eff, "CapBnd": bnd, "CapAmb": seZero,
		"NoNewPrivs": "1", "Seccomp": "2",
	}
}

// seWith returns m with the key/value pairs kv set.
func seWith(m map[string]string, kv ...string) map[string]string {
	m = maps.Clone(m)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// seCheckCaps checks the `probe caps` output for flags.
func seCheckCaps(t *testing.T, e *env, flags []string, want map[string]string) {
	t.Helper()
	if got := seCaps(t, e, flags...); !maps.Equal(got, want) {
		t.Errorf("flags %q: probe caps:\n%v\nwant:\n%v", flags, got, want)
	}
}

// seTry runs `probe try <op>` with flags and returns its verdict ("ok",
// "EPERM"...).
func seTry(t *testing.T, e *env, flags []string, op string) string {
	t.Helper()
	r := e.runProbe(flags, "try", op)
	if r.code != 0 {
		t.Fatalf("flags %q: try %s: want exit 0\n%s", flags, op, r)
	}
	return strings.TrimSpace(r.stdout)
}

// seCheckTry checks that `probe try <op>` gives want for every op.
func seCheckTry(t *testing.T, e *env, flags []string, want string, ops ...string) {
	t.Helper()
	for _, op := range ops {
		if got := seTry(t, e, flags, op); got != want {
			t.Errorf("flags %q: try %s = %s, want %s", flags, op, got, want)
		}
	}
}

func TestSecurityDefaults(t *testing.T) {
	e := newEnv(t)
	seCheckCaps(t, e, nil, seConfined(seDocker14, seDocker14))
	// The filter refuses mount, reboot, unshare and keyctl; sethostname is
	// allowed by the filter but needs CAP_SYS_ADMIN.
	seCheckTry(t, e, nil, "EPERM", "mount", "reboot", "unshare", "keyctl", "sethostname")
	// CAP_NET_RAW and CAP_CHOWN are among the 14 (chown last: it gives
	// /probe to 1000:1000).
	seCheckTry(t, e, nil, "ok", "rawsocket", "chown")
}

func TestSecurityCapDrop(t *testing.T) {
	t.Run("NET_RAW", func(t *testing.T) {
		e := newEnv(t)
		flags := []string{"--cap-drop", "NET_RAW"}
		const without = "00000000a80405fb" // the 14 minus CAP_NET_RAW (13)
		seCheckCaps(t, e, flags, seConfined(without, without))
		seCheckTry(t, e, flags, "EPERM", "rawsocket")
		seCheckTry(t, e, flags, "ok", "chown")
	})
	t.Run("ALL", func(t *testing.T) {
		e := newEnv(t)
		flags := []string{"--cap-drop", "ALL"}
		seCheckCaps(t, e, flags, seConfined(seZero, seZero))
		seCheckTry(t, e, flags, "EPERM", "chown", "rawsocket")
	})
}

// --cap-add SYS_ADMIN alone gives the capability, but the default filter
// still refuses mount (unlike Docker, it is not relaxed for CAP_SYS_ADMIN):
// mounting also needs --security-opt seccomp=unconfined.
func TestSecurityCapAddSysAdmin(t *testing.T) {
	e := newEnv(t)
	if err := os.Mkdir(filepath.Join(e.rootfs, "tmp"), 0o1777); err != nil { // probe try mount: tmpfs on /tmp
		t.Fatal(err)
	}
	const withSysAdmin = "00000000a82425fb" // the 14 plus CAP_SYS_ADMIN (21)

	flags := []string{"--cap-add", "SYS_ADMIN"}
	seCheckCaps(t, e, flags, seConfined(withSysAdmin, withSysAdmin))
	seCheckTry(t, e, flags, "ok", "sethostname") // in the container's UTS namespace
	seCheckTry(t, e, flags, "EPERM", "mount", "unshare")

	flags = []string{"--cap-add", "SYS_ADMIN", "--security-opt", "seccomp=unconfined"}
	seCheckCaps(t, e, flags, seWith(seConfined(withSysAdmin, withSysAdmin), "Seccomp", "0"))
	seCheckTry(t, e, flags, "ok", "mount")
}

func TestSecurityNoNewPrivileges(t *testing.T) {
	e := newEnv(t)
	// The filter is still loaded without no_new_privs.
	seCheckCaps(t, e, []string{"--security-opt", "no-new-privileges=false"},
		seWith(seConfined(seDocker14, seDocker14), "NoNewPrivs", "0"))
	seCheckCaps(t, e, []string{"--security-opt", "no-new-privileges=true"}, seConfined(seDocker14, seDocker14))
	seCheckCaps(t, e, []string{"--security-opt", "no-new-privileges=false", "-u", "1000"},
		seWith(seConfined(seZero, seDocker14), "NoNewPrivs", "0"))
}

func TestSecuritySeccompUnconfined(t *testing.T) {
	e := newEnv(t)
	flags := []string{"--security-opt", "seccomp=unconfined"}
	seCheckCaps(t, e, flags, seWith(seConfined(seDocker14, seDocker14), "Seccomp", "0"))
	// keyctl reaches the kernel: the session keyring's id, or ENOKEY if
	// there is none. Anything but the filter's EPERM.
	if got := seTry(t, e, flags, "keyctl"); got != "ok" && got != "ENOKEY" {
		t.Errorf("seccomp=unconfined: try keyctl = %s, want ok (or ENOKEY)", got)
	}
	// Still no CAP_SYS_ADMIN.
	seCheckTry(t, e, flags, "EPERM", "mount", "sethostname")
}

// A non-root user has no effective or permitted capability, but the
// bounding set is still the container's.
func TestSecurityUser(t *testing.T) {
	e := newEnv(t)
	flags := []string{"-u", "1000"}
	seCheckCaps(t, e, flags, seConfined(seZero, seDocker14))
	seCheckTry(t, e, flags, "EPERM", "chown", "rawsocket", "keyctl")
}

// With --init the program gets exactly the capabilities, no_new_privs and
// seccomp mode it gets without, init (confined too, but keeping CAP_SETUID,
// CAP_SETGID and CAP_KILL) still starts a non-root program without any
// capability, and still reaps orphans.
func TestSecurityInit(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{
		nil,
		{"-u", "1000"},
		{"--cap-drop", "ALL"},
		{"--cap-drop", "ALL", "-u", "1000"},
		{"--cap-drop", "NET_RAW", "--cap-add", "NET_ADMIN"},
		{"--cap-add", "SYS_ADMIN", "--security-opt", "seccomp=unconfined"},
		{"--security-opt", "no-new-privileges=false"},
	} {
		plain := seCaps(t, e, flags...)
		withInit := seCaps(t, e, append([]string{"--init"}, flags...)...)
		if !maps.Equal(plain, withInit) {
			t.Errorf("flags %q: --init changes the program's status:\n%v\nwithout --init:\n%v", flags, withInit, plain)
		}
		if len(plain) != 7 {
			t.Errorf("flags %q: probe caps printed %v", flags, plain)
		}
	}
	initFlags := []string{"--init"}
	seCheckCaps(t, e, initFlags, seConfined(seDocker14, seDocker14))
	seCheckTry(t, e, initFlags, "EPERM", "mount", "keyctl", "unshare")
	for _, flags := range [][]string{initFlags, {"--init", "-u", "1000", "--cap-drop", "ALL"}} {
		r := e.runProbe(flags, "orphans", "2")
		if r.code != 0 || strings.TrimSpace(r.stdout) != "zombies 0" {
			t.Errorf("flags %q: want zombies 0 and exit 0\n%s", flags, r)
		}
	}
	// The program is not PID 1 under --init: init stays and is confined.
	r := e.runProbe(initFlags, "ps")
	if got := lines(r.stdout); r.code != 0 || !slices.Contains(got, "1") || len(got) != 2 {
		t.Errorf("--init: want init (1) and the program\n%s", r)
	}
}
