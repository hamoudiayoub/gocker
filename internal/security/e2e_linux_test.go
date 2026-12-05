package security

// End-to-end checks on the real kernel, in disposable helper processes:
// the test re-executes this test binary, which applies the real Finalize
// (or FinalizeInit) to ITSELF on its locked main thread, then execs (or, as
// --init does, forks) this binary again in "report" mode, which prints its
// /proc/self/status and tries a few system calls. Nothing is ever applied
// to the test process itself. The calls tried cannot change the machine
// whatever the outcome: keyctl only reads the session keyring id, clone3
// and clone get invalid arguments the kernel rejects with EINVAL, unshare
// only gives a new UTS namespace to the short-lived report process.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/testutil"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

const (
	modeEnv   = "GOCKER_SECURITY_TEST_MODE"   // finalize, finalize-init, report, sleep
	configEnv = "GOCKER_SECURITY_TEST_CONFIG" // ContainerConfig as JSON
	userEnv   = "GOCKER_SECURITY_TEST_USER"   // uid:gid:g1,g2
	chownEnv  = "GOCKER_SECURITY_TEST_CHOWN"  // file the report chowns to 1000:1000
)

// init locks the helper's main goroutine to the main thread, like gocker
// init does, before anything else runs.
func init() {
	if os.Getenv(modeEnv) != "" {
		runtime.LockOSThread()
	}
}

func TestMain(m *testing.M) {
	switch os.Getenv(modeEnv) {
	case "":
		// Helpers execute this binary as uid 1000: under `sudo go test` it
		// must be copied out of root's private build directory first.
		testutil.ReexecFromAccessibleCopy()
		os.Exit(m.Run())
	case "finalize":
		os.Exit(helperFinalize(false))
	case "finalize-init":
		os.Exit(helperFinalize(true))
	case "report":
		os.Exit(helperReport())
	case "sleep":
		unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0)
		time.Sleep(20 * time.Second)
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

func helperFail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	return 1
}

// helperFinalize confines this process, then runs the report: by execve
// (Finalize) or as a child started with the user's credentials
// (FinalizeInit, like gocker init --init).
func helperFinalize(asInit bool) int {
	var cfg types.ContainerConfig
	if err := json.Unmarshal([]byte(os.Getenv(configEnv)), &cfg); err != nil {
		return helperFail("config: %v", err)
	}
	u, err := parseUser(os.Getenv(userEnv))
	if err != nil {
		return helperFail("user: %v", err)
	}
	if unix.Gettid() != unix.Getpid() {
		return helperFail("not on the main thread")
	}
	exe, err := os.Executable()
	if err != nil {
		return helperFail("%v", err)
	}
	env := []string{modeEnv + "=report", chownEnv + "=" + os.Getenv(chownEnv)}
	if !asInit {
		if err := Finalize(&cfg, u); err != nil {
			return helperFail("Finalize: %v", err)
		}
		err := unix.Exec(exe, []string{exe}, env)
		return helperFail("exec: %v", err)
	}

	if err := FinalizeInit(&cfg); err != nil {
		return helperFail("FinalizeInit: %v", err)
	}
	status, err := readStatus("/proc/self/status")
	if err != nil {
		return helperFail("%v", err)
	}
	for _, k := range statusFields {
		fmt.Printf("init:%s %s\n", k, status[k])
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil {
		fmt.Printf("init:Dumpable %v\n", err)
	} else {
		fmt.Printf("init:Dumpable %d\n", dumpable)
	}
	fmt.Printf("init:threads %s\n", sameThreads(status))

	cred := &syscall.Credential{Uid: uint32(u.UID), Gid: uint32(u.GID)}
	for _, g := range u.Groups {
		cred.Groups = append(cred.Groups, uint32(g))
	}
	start := func(mode string) (int, error) {
		return syscall.ForkExec(exe, []string{exe}, &syscall.ProcAttr{
			Env:   []string{modeEnv + "=" + mode, chownEnv + "=" + os.Getenv(chownEnv)},
			Files: []uintptr{0, 1, 2},
			Sys:   &syscall.SysProcAttr{Credential: cred},
		})
	}
	pid, err := start("report")
	if err != nil {
		return helperFail("start report: %v", err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || ws.ExitStatus() != 0 {
		return helperFail("report: %v, status %v", err, ws)
	}
	// The supervisor can still signal a program of another uid.
	pid, err = start("sleep")
	if err != nil {
		return helperFail("start sleep: %v", err)
	}
	kerr := syscall.Kill(pid, syscall.SIGTERM)
	if kerr != nil {
		syscall.Kill(pid, syscall.SIGKILL) // as a last resort; may fail too
	}
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return helperFail("wait sleep: %v", err)
	}
	if kerr == nil && ws.Signaled() && ws.Signal() == syscall.SIGTERM {
		fmt.Println("init:kill ok")
	} else {
		fmt.Printf("init:kill %v (status %v)\n", errnoName(kerr), ws)
	}
	return 0
}

// sameThreads tells whether every thread of the process has the main
// thread's security attributes.
func sameThreads(main map[string]string) string {
	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(tasks) < 2 {
		return fmt.Sprintf("error: %d tasks, %v", len(tasks), err)
	}
	for _, p := range tasks {
		st, err := readStatus(p)
		if err != nil {
			return "error: " + err.Error()
		}
		for _, k := range statusFields {
			if st[k] != main[k] {
				return fmt.Sprintf("%s differs in %s: %s", k, p, st[k])
			}
		}
	}
	return "same"
}

var statusFields = []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"}

func readStatus(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

func parseUser(s string) (user.User, error) {
	f := strings.Split(s, ":")
	if len(f) != 3 {
		return user.User{}, fmt.Errorf("%q: want uid:gid:groups", s)
	}
	var u user.User
	var err error
	if u.UID, err = strconv.Atoi(f[0]); err != nil {
		return u, err
	}
	if u.GID, err = strconv.Atoi(f[1]); err != nil {
		return u, err
	}
	for _, g := range strings.Split(f[2], ",") {
		n, err := strconv.Atoi(g)
		if err != nil {
			return u, err
		}
		u.Groups = append(u.Groups, n)
	}
	return u, nil
}

// helperReport prints the status fields, then the outcome of each call.
func helperReport() int {
	status, err := readStatus("/proc/self/status")
	if err != nil {
		return helperFail("%v", err)
	}
	fmt.Printf("uid %d\n", os.Getuid())
	for _, k := range statusFields {
		fmt.Println(k, status[k])
	}
	try := func(name string, err error) { fmt.Printf("try:%s %s\n", name, errnoName(err)) }
	raw := func(trap, a1, a2, a3 uintptr) error {
		if _, _, e := unix.RawSyscall(trap, a1, a2, a3); e != 0 {
			return e
		}
		return nil
	}
	try("getpid", raw(unix.SYS_GETPID, 0, 0, 0))
	// KEYCTL_GET_KEYRING_ID of KEY_SPEC_SESSION_KEYRING, without creating it.
	sessionKeyring := unix.KEY_SPEC_SESSION_KEYRING // -3
	try("keyctl", raw(unix.SYS_KEYCTL, unix.KEYCTL_GET_KEYRING_ID, uintptr(sessionKeyring), 0))
	try("unshare", unix.Unshare(unix.CLONE_NEWUTS))
	// clone3 with a NULL, zero-size argument: EINVAL from the kernel.
	try("clone3", raw(unix.SYS_CLONE3, 0, 0, 0))
	// CLONE_NEWNS with CLONE_FS is always EINVAL in the kernel: no child.
	try("clone-newns", raw(unix.SYS_CLONE, unix.CLONE_NEWNS|unix.CLONE_FS, 0, 0))
	if nativeArch != nil && nativeArch.x32 {
		try("x32", raw(x32SyscallBit|unix.SYS_GETPID, 0, 0, 0))
	}
	try("chown", os.Chown(os.Getenv(chownEnv), 1000, 1000))
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err == nil {
		unix.Close(fd)
	}
	try("rawsocket", err)
	return 0
}

func errnoName(err error) string {
	if err == nil {
		return "ok"
	}
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return "error " + err.Error()
	}
	switch errno {
	case unix.EPERM:
		return "EPERM"
	case unix.EINVAL:
		return "EINVAL"
	case unix.ENOSYS:
		return "ENOSYS"
	case unix.ENOKEY:
		return "ENOKEY"
	case unix.EACCES:
		return "EACCES"
	}
	return fmt.Sprintf("errno %d", int(errno))
}

// runHelper runs the helper in mode for cfg and u and returns what it
// printed, as a map.
func runHelper(t *testing.T, mode string, cfg types.ContainerConfig, u string) map[string]string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (scripts/test-linux.sh runs the tests as root in WSL)")
	}
	dir, err := os.MkdirTemp("", "gocker-security-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// Reachable by uid 1000, the file itself owned by root.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "file")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Env = []string{modeEnv + "=" + mode, configEnv + "=" + string(data), userEnv + "=" + u, chownEnv + "=" + target}
	cmd.Dir = "/"
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper %s: %v\nstdout:\n%s\nstderr:\n%s", mode, err, out, stderr.String())
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, _ := strings.Cut(l, " ")
		got[k] = v
	}
	return got
}

// check compares got with want; a want value "!X" means anything but X.
func check(t *testing.T, got, want map[string]string) {
	t.Helper()
	for k, w := range want {
		g, ok := got[k]
		switch {
		case !ok:
			t.Errorf("%s missing", k)
		case strings.HasPrefix(w, "!") && g == w[1:]:
			t.Errorf("%s = %s, want anything else", k, g)
		case !strings.HasPrefix(w, "!") && g != w:
			t.Errorf("%s = %s, want %s", k, g, w)
		}
	}
	if t.Failed() {
		t.Logf("helper output: %v", got)
	}
}

const (
	zero     = "0000000000000000"
	docker14 = "00000000a80425fb"
)

// confined is the expected report of a confined process with effective
// and permitted sets eff and bounding set bnd.
func confined(uid, eff, bnd string) map[string]string {
	m := map[string]string{
		"uid": uid, "CapInh": zero, "CapPrm": eff, "CapEff": eff, "CapBnd": bnd, "CapAmb": zero,
		"NoNewPrivs": "1", "Seccomp": "2",
		"try:getpid": "ok", "try:keyctl": "EPERM", "try:unshare": "EPERM",
		"try:clone3": "ENOSYS", "try:clone-newns": "EPERM",
	}
	if nativeArch != nil && nativeArch.x32 {
		m["try:x32"] = "EPERM"
	}
	return m
}

func with(m map[string]string, kv ...string) map[string]string {
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

const (
	asRoot  = "0:0:0"
	asAlice = "1000:1000:1000"
)

func TestFinalizeEndToEnd(t *testing.T) {
	allNamed := fmt.Sprintf("%016x", uint64(namedUpTo(kernelLastCap())))
	tests := []struct {
		name string
		cfg  types.ContainerConfig
		user string
		want map[string]string
	}{
		{"defaults as root", types.ContainerConfig{}, asRoot,
			with(confined("0", docker14, docker14), "try:chown", "ok", "try:rawsocket", "ok")},
		{"defaults as uid 1000", types.ContainerConfig{}, asAlice,
			with(confined("1000", zero, docker14), "try:chown", "EPERM", "try:rawsocket", "EPERM")},
		{"cap-drop ALL", types.ContainerConfig{CapDrop: []string{"ALL"}}, asRoot,
			with(confined("0", zero, zero), "try:chown", "EPERM", "try:rawsocket", "EPERM")},
		{"cap-drop NET_RAW", types.ContainerConfig{CapDrop: []string{"NET_RAW"}}, asRoot,
			with(confined("0", "00000000a80405fb", "00000000a80405fb"), "try:chown", "ok", "try:rawsocket", "EPERM")},
		{"cap-add SYS_ADMIN", types.ContainerConfig{CapAdd: []string{"SYS_ADMIN"}}, asRoot,
			confined("0", "00000000a82425fb", "00000000a82425fb")},
		{"cap-add ALL", types.ContainerConfig{CapAdd: []string{"ALL"}}, asRoot,
			confined("0", allNamed, allNamed)},
		{"seccomp unconfined", types.ContainerConfig{Seccomp: "unconfined"}, asRoot,
			with(confined("0", docker14, docker14), "Seccomp", "0", "try:keyctl", "!EPERM",
				"try:clone3", "EINVAL", "try:clone-newns", "EINVAL", "try:x32", "!EPERM")},
		// The filter is loaded although no_new_privs is not set: before
		// capset and setuid drop CAP_SYS_ADMIN.
		{"new privileges as root", types.ContainerConfig{AllowNewPrivileges: true}, asRoot,
			with(confined("0", docker14, docker14), "NoNewPrivs", "0")},
		{"new privileges as uid 1000", types.ContainerConfig{AllowNewPrivileges: true}, asAlice,
			with(confined("1000", zero, docker14), "NoNewPrivs", "0")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if nativeArch == nil || !nativeArch.x32 {
				delete(tt.want, "try:x32")
			}
			check(t, runHelper(t, "finalize", tt.cfg, tt.user), tt.want)
		})
	}
}

// --init: init confines itself (every thread), stays able to signal its
// child, and the child gets what Finalize would give it.
func TestFinalizeInitEndToEnd(t *testing.T) {
	const keep = "00000000000000e0" // CAP_KILL, CAP_SETGID, CAP_SETUID
	initWant := func(eff, bnd string) map[string]string {
		return map[string]string{
			"init:CapEff": eff, "init:CapPrm": eff, "init:CapInh": zero, "init:CapAmb": zero, "init:CapBnd": bnd,
			"init:NoNewPrivs": "1", "init:Seccomp": "2", "init:Dumpable": "0", "init:threads": "same", "init:kill": "ok",
		}
	}
	merge := func(a, b map[string]string) map[string]string {
		for k, v := range b {
			a[k] = v
		}
		return a
	}
	tests := []struct {
		name string
		cfg  types.ContainerConfig
		user string
		want map[string]string
	}{
		{"defaults as root", types.ContainerConfig{}, asRoot,
			merge(initWant(docker14, docker14), with(confined("0", docker14, docker14), "try:chown", "ok"))},
		{"defaults as uid 1000", types.ContainerConfig{}, asAlice,
			merge(initWant(docker14, docker14), with(confined("1000", zero, docker14), "try:chown", "EPERM"))},
		// The child can still switch user and init still signal it.
		{"cap-drop ALL as uid 1000", types.ContainerConfig{CapDrop: []string{"ALL"}}, asAlice,
			merge(initWant(keep, zero), confined("1000", zero, zero))},
		// no_new_privs caps root's execve to its permitted set before exec:
		// what init keeps does not leak into the program.
		{"cap-drop ALL as root", types.ContainerConfig{CapDrop: []string{"ALL"}}, asRoot,
			merge(initWant(keep, zero), with(confined("0", zero, zero), "try:chown", "EPERM"))},
		{"new privileges as root", types.ContainerConfig{AllowNewPrivileges: true}, asRoot,
			merge(with(initWant(docker14, docker14), "init:NoNewPrivs", "0"),
				with(confined("0", docker14, docker14), "NoNewPrivs", "0"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if nativeArch == nil || !nativeArch.x32 {
				delete(tt.want, "try:x32")
			}
			check(t, runHelper(t, "finalize-init", tt.cfg, tt.user), tt.want)
		})
	}
}
