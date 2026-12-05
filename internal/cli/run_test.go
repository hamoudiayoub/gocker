package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestBuildEnv(t *testing.T) {
	host := map[string]string{"TERM": "xterm", "LANG": "C.UTF-8"}
	lookup := func(k string) (string, bool) { v, ok := host[k]; return v, ok }
	for _, tc := range []struct {
		name  string
		flags []string
		want  []string
	}{
		// No HOME: init sets it from the container's /etc/passwd.
		{"defaults", nil, []string{"PATH=" + defaultPath, "HOSTNAME=abc"}},
		{"user vars in order", []string{"B=2", "A=1"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "B=2", "A=1"}},
		{"later wins, first position kept", []string{"A=1", "B=2", "A=3"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "A=3", "B=2"}},
		{"value with =", []string{"OPTS=a=b=c"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "OPTS=a=b=c"}},
		{"empty value", []string{"EMPTY="}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "EMPTY="}},
		{"copy from host", []string{"TERM", "UNSET_VAR", "LANG"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "TERM=xterm", "LANG=C.UTF-8"}},
		{"overrides", []string{"HOME=/home/me", "PATH=/bin", "HOSTNAME=custom"}, []string{"PATH=/bin", "HOSTNAME=custom", "HOME=/home/me"}},
	} {
		got, err := buildEnv(nil, tc.flags, "abc", lookup)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: buildEnv(%q) =\n %q\nwant\n %q", tc.name, tc.flags, got, tc.want)
		}
	}
	for _, bad := range []string{"=x", "", "A=\x00"} {
		if _, err := buildEnv(nil, []string{bad}, "abc", lookup); err == nil {
			t.Errorf("buildEnv(%q) succeeded, want error", bad)
		}
	}
}

func TestParseRunArgs(t *testing.T) {
	o, err := parseRunArgs([]string{"--rootfs", "/r", "--name", "web", "-e", "A=1", "-e", "B", "-i", "--rm",
		"-w", "/srv/../app/", "--hostname", "box", "--network", "host",
		"ls", "-la", "--name", "x", "-e", "C=3", "-d", "-m", "1g"})
	if err != nil {
		t.Fatal(err)
	}
	if o.rootfs != "/r" || o.name != "web" || o.hostname != "box" || o.network != "host" ||
		!o.interactive || !o.autoRemove || o.workdir != "/app" || o.detach || o.init {
		t.Errorf("options = %+v", o)
	}
	if !reflect.DeepEqual(o.env, []string{"A=1", "B"}) {
		t.Errorf("env = %q", o.env)
	}
	if want := []string{"ls", "-la", "--name", "x", "-e", "C=3", "-d", "-m", "1g"}; !reflect.DeepEqual(o.args, want) {
		t.Errorf("args = %q, want %q (flags after the command belong to it)", o.args, want)
	}
	if o.resources != (types.Resources{}) {
		t.Errorf("resources = %+v, want none", o.resources)
	}

	o, err = parseRunArgs([]string{"--rootfs", "/r", "--", "echo", "hi"})
	if err != nil || !reflect.DeepEqual(o.args, []string{"echo", "hi"}) {
		t.Errorf("-- separator: %+v, %v", o, err)
	}
	if o.network != types.NetworkBridge || o.ports != nil {
		t.Errorf("default network = %q, ports %v; want bridge without ports", o.network, o.ports)
	}

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"--rootfs", "/r"}, `"gocker run --rootfs" requires a command`},
		{[]string{}, `"gocker run" requires an image`},
		{[]string{"--name", "x"}, `"gocker run" requires an image`},
		{[]string{"", "sh"}, "the image name must not be empty"},
		{[]string{"--rootfs", "/r", "-dit", "sh"}, "cannot be used together"},
		{[]string{"--rootfs", "/r", "--security-opt", "apparmor=unconfined", "sh"}, `invalid --security-opt "apparmor=unconfined"`},
		{[]string{"-u", "a:b:c", "alpine"}, "invalid -u/--user"},
		{[]string{"-u", ":0", "alpine"}, "invalid -u/--user"},
		{[]string{"-u", "0:", "alpine"}, "invalid -u/--user"},
		{[]string{"--user", "my user", "alpine"}, "invalid -u/--user"},
		{[]string{"--rootfs", "/r", "-d", "-i", "sh"}, "-d/--detach and -i/--interactive cannot be used together"},
		{[]string{"--rootfs", "/r", "-di", "sh"}, "cannot be used together"},
		{[]string{"--rootfs", "/r", "-m", "abc", "sh"}, "-m/--memory: invalid memory limit"},
		{[]string{"--rootfs", "/r", "-m", "1m", "sh"}, "minimum memory limit"},
		{[]string{"--rootfs", "/r", "-m", "-5m", "sh"}, "-m/--memory"},
		{[]string{"--rootfs", "/r", "--cpus", "0", "sh"}, "invalid --cpus"},
		{[]string{"--rootfs", "/r", "--cpus", "-1", "sh"}, "invalid --cpus"},
		{[]string{"--rootfs", "/r", "--cpus", "lots", "sh"}, "invalid --cpus"},
		{[]string{"--rootfs", "/r", "--pids-limit", "0", "sh"}, "invalid --pids-limit value 0"},
		{[]string{"--rootfs", "/r", "--pids-limit", "-3", "sh"}, "invalid --pids-limit value -3"},
		{[]string{"--rootfs", "/r", "--pids-limit", "many", "sh"}, `invalid argument "many" for "--pids-limit"`},
		{[]string{"--rootfs", "/r", "--network", "weird", "sh"}, `invalid --network "weird": use bridge, none or host`},
		{[]string{"--rootfs", "/r", "-w", "rel/dir", "sh"}, "must be an absolute path"},
		{[]string{"--rootfs", "/r", "--name", "bad name", "sh"}, "invalid container name"},
		{[]string{"--rootfs", "/r", "--name", "-x", "sh"}, "invalid container name"},
		{[]string{"--rootfs", "/r", "--hostname", strings.Repeat("h", 65), "sh"}, "invalid hostname"},
		{[]string{"--rootfs", "/r", "--hostname", "a/b", "sh"}, "invalid hostname"},
		{[]string{"--rootfs", "/r", "", "x"}, "must not be empty"},
		{[]string{"--rootfs", "/r", "--bogus", "sh"}, "unknown flag: --bogus"},
	} {
		_, err := parseRunArgs(tc.argv)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseRunArgs(%q) error = %v, want it to contain %q", tc.argv, err, tc.want)
		}
	}
}

func TestParseRunResources(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want types.Resources
	}{
		{[]string{"-m", "64m"}, types.Resources{MemoryBytes: 64 << 20}},
		{[]string{"--memory", "1G"}, types.Resources{MemoryBytes: 1 << 30}},
		{[]string{"-m", "0"}, types.Resources{}},
		{[]string{"--cpus", "0.5"}, types.Resources{NanoCPUs: 500000000}},
		{[]string{"--cpus", "2"}, types.Resources{NanoCPUs: 2000000000}},
		{[]string{"--pids-limit", "64"}, types.Resources{PidsLimit: 64}},
		{[]string{"-m", "256m", "--cpus", "1.5", "--pids-limit", "10"}, types.Resources{MemoryBytes: 256 << 20, NanoCPUs: 1500000000, PidsLimit: 10}},
	} {
		argv := append(append([]string{"--rootfs", "/r"}, tc.argv...), "sh")
		o, err := parseRunArgs(argv)
		if err != nil {
			t.Errorf("parseRunArgs(%q): %v", argv, err)
			continue
		}
		if o.resources != tc.want {
			t.Errorf("parseRunArgs(%q) resources = %+v, want %+v", argv, o.resources, tc.want)
		}
	}
}

func TestBuildConfig(t *testing.T) {
	o, err := parseRunArgs([]string{"--rootfs", "/r", "-e", "FOO=bar", "/bin/sh", "-c", "true"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cfg, err := o.buildConfig(now, func(string) (string, bool) { return "", false }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !container.ValidID(cfg.ID) || !container.ValidName(cfg.Name) {
		t.Errorf("ID %q / name %q invalid", cfg.ID, cfg.Name)
	}
	if cfg.Hostname != cfg.ID[:12] {
		t.Errorf("hostname = %q, want short ID %q", cfg.Hostname, cfg.ID[:12])
	}
	wantEnv := []string{"PATH=" + defaultPath, "HOSTNAME=" + cfg.ID[:12], "FOO=bar"} // no HOME
	if !reflect.DeepEqual(cfg.Env, wantEnv) {
		t.Errorf("env = %q, want %q", cfg.Env, wantEnv)
	}
	if cfg.RootfsDir != "/r" || cfg.NetworkMode != "bridge" || cfg.Ports != nil || cfg.Image != "" || cfg.ImageDigest != "" ||
		cfg.DiffIDs != nil || cfg.User != "" || cfg.StopSignal != "" || cfg.WorkingDir != "" || cfg.TTY || cfg.Detach ||
		cfg.Init || cfg.AutoRemove || cfg.Resources != (types.Resources{}) ||
		!reflect.DeepEqual(cfg.Args, []string{"/bin/sh", "-c", "true"}) || !cfg.CreatedAt.Equal(now) {
		t.Errorf("config = %+v", cfg)
	}

	o, err = parseRunArgs([]string{"--rootfs", "/r", "-d", "--rm", "--init", "-m", "64m", "--cpus", "0.5", "--pids-limit", "7", "sh"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = o.buildConfig(now, func(string) (string, bool) { return "", false }, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := types.Resources{MemoryBytes: 64 << 20, NanoCPUs: 500000000, PidsLimit: 7}
	if !cfg.Detach || !cfg.AutoRemove || !cfg.Init || cfg.Interactive || cfg.Resources != want {
		t.Errorf("config = %+v", cfg)
	}
}

func TestRunForeground(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	rootfs := t.TempDir()
	var during *types.ContainerState
	f.run = func(o shim.Options) (int, error) {
		// The container is stored before the shim runs it.
		st, err := store.LoadState(o.ID)
		if err != nil {
			t.Error(err)
		}
		during = st
		io.WriteString(o.Stdout, "hello from the container\n")
		io.WriteString(o.Stderr, "warning from the container\n")
		return 3, nil
	}

	code, stdout, stderr := runCLI("run", "--rootfs", rootfs, "--name", "web", "-e", "A=1", "/bin/echo", "hi")
	if code != 3 {
		t.Fatalf("exit code = %d, want the container's 3 (stderr %q)", code, stderr)
	}
	if stdout != "hello from the container\n" || stderr != "warning from the container\n" {
		t.Errorf("stdout %q, stderr %q: they must carry only the container output", stdout, stderr)
	}
	if len(f.runOpts) != 1 || len(f.spawned) != 0 {
		t.Fatalf("shim.Run called %d times, Spawn %d times", len(f.runOpts), len(f.spawned))
	}
	o := f.runOpts[0]
	if o.Stdin != nil {
		t.Error("stdin attached without -i")
	}
	if o.Signals == nil {
		t.Error("no signal channel given to the shim")
	}
	c := onlyContainer(t, store)
	cfg := c.Config
	if o.ID != cfg.ID || cfg.Name != "web" || cfg.RootfsDir != rootfs || cfg.Hostname != cfg.ID[:12] ||
		cfg.Detach || cfg.AutoRemove || !reflect.DeepEqual(cfg.Args, []string{"/bin/echo", "hi"}) {
		t.Errorf("options %+v, config %+v", o, cfg)
	}
	if during == nil || during.Status != types.StatusCreated {
		t.Errorf("state when the shim starts = %+v, want created", during)
	}
	// The shim owns the state now: the CLI does not touch it.
	if c.State.Status != types.StatusCreated {
		t.Errorf("CLI changed the state: %+v", c.State)
	}
}

func TestRunForegroundFlags(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "-i", "--rm", "--init", "-m", "64m", "--cpus", "0.5", "--pids-limit", "100", "cat")
	if code != 0 {
		t.Fatalf("exit code = %d (stderr %q)", code, stderr)
	}
	if f.runOpts[0].Stdin == nil {
		t.Error("stdin not attached with -i")
	}
	// --rm in the foreground is the shim's job too (AutoRemove).
	cfg := onlyContainer(t, store).Config
	want := types.Resources{MemoryBytes: 64 << 20, NanoCPUs: 500000000, PidsLimit: 100}
	if !cfg.AutoRemove || !cfg.Init || !cfg.Interactive || cfg.Detach || cfg.Resources != want {
		t.Errorf("config = %+v", cfg)
	}
}

func TestRunForegroundErrors(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	for _, tc := range []struct {
		code   int
		err    error
		want   int
		stderr string
	}{
		{-1, &runtime.InitError{ExitCode: 127, Message: `exec "nope": executable file not found in $PATH`}, 127,
			"gocker: exec \"nope\": executable file not found in $PATH\n"},
		{-1, &runtime.InitError{ExitCode: 126, Message: "permission denied"}, 126, "gocker: permission denied\n"},
		{-1, errors.New("clone: operation not permitted"), 125, "gocker: clone: operation not permitted\n"},
		{0, errors.New("create cgroup: busy"), 125, "gocker: create cgroup: busy\n"},
		{137, errors.New("record state: disk full"), 137, "gocker: record state: disk full\n"},
		{300, nil, 125, "gocker: container exited with invalid status 300\n"},
		{130, nil, 130, ""},
	} {
		f.run = func(shim.Options) (int, error) { return tc.code, tc.err }
		code, stdout, stderr := runCLI("run", "--rootfs", t.TempDir(), "--rm", "x")
		if code != tc.want || stdout != "" || stderr != tc.stderr {
			t.Errorf("shim.Run = %d, %v: code %d, stdout %q, stderr %q; want %d, %q", tc.code, tc.err, code, stdout, stderr, tc.want, tc.stderr)
		}
	}
}

func TestRunDetached(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	code, stdout, stderr := runCLI("run", "-d", "--rm", "--name", "bg", "--rootfs", t.TempDir(), "sleep", "100")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	c := onlyContainer(t, store)
	if stdout != c.Config.ID+"\n" || !container.ValidID(strings.TrimSpace(stdout)) {
		t.Errorf("stdout %q, want the full ID %s", stdout, c.Config.ID)
	}
	if !reflect.DeepEqual(f.spawned, []string{c.Config.ID}) || len(f.runOpts) != 0 {
		t.Errorf("spawned %q, Run called %d times", f.spawned, len(f.runOpts))
	}
	if !c.Config.Detach || !c.Config.AutoRemove || c.Config.Name != "bg" {
		t.Errorf("config = %+v", c.Config)
	}

	f.spawnErr = &runtime.InitError{ExitCode: 127, Message: `exec "nope": not found`}
	code, stdout, stderr = runCLI("run", "-d", "--rootfs", t.TempDir(), "nope")
	if code != 127 || stdout != "" || stderr != "gocker: exec \"nope\": not found\n" {
		t.Errorf("InitError: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	f.spawnErr = errors.New("start shim: fork failed")
	code, stdout, stderr = runCLI("run", "-d", "--rootfs", t.TempDir(), "x")
	if code != 125 || stdout != "" || stderr != "gocker: start shim: fork failed\n" {
		t.Errorf("other error: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRunNameInUse(t *testing.T) {
	setRoot(t)
	installFakeShim(t)
	if code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "--name", "web", "true"); code != 0 {
		t.Fatalf("first run: %d %s", code, stderr)
	}
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "--name", "web", "true")
	if code != 125 || !strings.Contains(stderr, "already in use") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}

func TestRunValidationErrors(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	dir := t.TempDir()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"run"}, "gocker: \"gocker run\" requires an image: gocker run [flags] IMAGE [CMD [ARG...]] (or --rootfs <dir> <cmd>)\nSee 'gocker run --help'.\n"},
		{[]string{"run", "-u", "a:b:c", "alpine"}, "invalid -u/--user"},
		{[]string{"run", "--rootfs", dir, "--entrypoint", ""}, "no command specified\nSee 'gocker run --help'.\n"},
		{[]string{"pull"}, "accepts 1 arg"},
		{[]string{"pull", "a", "b"}, "accepts 1 arg"},
		{[]string{"images", "extra"}, "See 'gocker images --help'."},
		{[]string{"run", "--rootfs", "/does/not/exist", "ls"}, "invalid --rootfs"},
		{[]string{"run", "--rootfs", file, "ls"}, "is not a directory"},
		{[]string{"run", "--bogus"}, "gocker: unknown flag: --bogus\nSee 'gocker run --help'.\n"},
		{[]string{"run", "--rootfs", dir}, "requires a command"},
		{[]string{"run", "--rootfs", dir, "-m", "bad", "ls"}, "-m/--memory: invalid memory limit"},
		{[]string{"run", "--rootfs", dir, "--cpus", "0", "ls"}, "invalid --cpus"},
		{[]string{"run", "--rootfs", dir, "--pids-limit", "0", "ls"}, "invalid --pids-limit"},
		{[]string{"run", "--rootfs", dir, "-d", "-i", "ls"}, "has no stdin\nSee 'gocker run --help'.\n"},
		{[]string{"frobnicate"}, `unknown command "frobnicate"`},
		{[]string{"ps", "extra"}, "See 'gocker ps --help'."},
		{[]string{"rm"}, "requires at least 1 arg"},
		{[]string{"stop"}, "requires at least 1 arg"},
		{[]string{"inspect"}, "requires at least 1 arg"},
		{[]string{"logs"}, "accepts 1 arg"},
		{[]string{"logs", "a", "b"}, "accepts 1 arg"},
	} {
		code, stdout, stderr := runCLI(tc.args...)
		if code != 125 || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%q: code %d, stdout %q, stderr %q; want 125 and %q", tc.args, code, stdout, stderr, tc.want)
		}
	}

	geteuid = func() int { return 1000 }
	code, _, stderr := runCLI("run", "--rootfs", dir, "ls")
	if code != 125 || !strings.Contains(stderr, "requires root") {
		t.Errorf("non-root: code %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLI("run", "alpine")
	if code != 125 || !strings.Contains(stderr, "requires root") {
		t.Errorf("non-root image run: code %d, stderr %q", code, stderr)
	}
	if len(f.runOpts) != 0 || len(f.spawned) != 0 {
		t.Error("shim started despite invalid arguments")
	}
	if len(f.images.gets) != 0 || len(f.images.pulls) != 0 {
		t.Errorf("image store used despite invalid arguments: gets %q, pulls %q", f.images.gets, f.images.pulls)
	}
	if list, _ := newStore().List(); len(list) != 0 {
		t.Errorf("%d containers created by invalid runs", len(list))
	}
}

func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{{}, {"--help"}, {"run", "--help"}, {"pull", "--help"}, {"images", "--help"},
		{"ps", "-h"}, {"logs", "--help"}, {"stop", "--help"}, {"rm", "--help"}, {"stats", "--help"}, {"inspect", "--help"}} {
		if code, _, stderr := runCLI(args...); code != 0 {
			t.Errorf("%q: code %d, stderr %q", args, code, stderr)
		}
	}
	_, stdout, _ := runCLI("--help")
	for _, c := range []string{"pull", "images", "run", "rm"} {
		if !strings.Contains(stdout, "  "+c+" ") {
			t.Errorf("gocker --help does not list %s:\n%s", c, stdout)
		}
	}
	_, stdout, _ = runCLI("run", "--help")
	low := strings.ToLower(stdout)
	if strings.Contains(low, "phase 1") || strings.Contains(low, "phase 3") || !strings.Contains(stdout, "IMAGE [CMD [ARG...]]") ||
		!strings.Contains(stdout, "--detach") || !strings.Contains(stdout, "--memory") || !strings.Contains(stdout, "--pids-limit") ||
		!strings.Contains(stdout, "--entrypoint") || !strings.Contains(stdout, "-u, --user") || !strings.Contains(stdout, "--rootfs") {
		t.Errorf("run --help:\n%s", stdout)
	}
	if !strings.Contains(stdout, "-p, --publish") || !strings.Contains(stdout, "--network") || !strings.Contains(stdout, "bridge") {
		t.Errorf("run --help does not document --publish and the bridge network:\n%s", stdout)
	}
	for _, flag := range []string{"-t, --tty", "-v, --volume", "--cap-add", "--cap-drop", "--security-opt", "seccomp=unconfined", "no-new-privileges"} {
		if !strings.Contains(stdout, flag) {
			t.Errorf("run --help does not document %s:\n%s", flag, stdout)
		}
	}
	if strings.Contains(low, "not supported yet") || strings.Contains(low, "phase 5") {
		t.Errorf("run --help mentions unsupported flags:\n%s", stdout)
	}
}

func TestRelaySignals(t *testing.T) {
	in := make(chan os.Signal, 8)
	out := make(chan os.Signal, 8)
	stop := make(chan struct{})
	done := make(chan struct{})
	var errb bytes.Buffer
	go func() {
		relaySignals(in, out, stop, &errb)
		close(done)
	}()
	in <- syscall.SIGTERM
	in <- syscall.SIGHUP
	in <- os.Interrupt
	in <- os.Interrupt
	in <- os.Interrupt // third interrupt: SIGKILL instead
	in <- os.Interrupt // and from then on
	want := []os.Signal{syscall.SIGTERM, syscall.SIGHUP, os.Interrupt, os.Interrupt, syscall.SIGKILL, syscall.SIGKILL}
	var got []os.Signal
	for len(got) < len(want) {
		select {
		case sig := <-out:
			got = append(got, sig)
		case <-time.After(5 * time.Second):
			t.Fatalf("relayed only %v", got)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("relayed %v, want %v", got, want)
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relaySignals did not return after stop")
	}
	if strings.Count(errb.String(), "killing the container") != 1 {
		t.Errorf("stderr %q", errb.String())
	}

	// A relay blocked on a full output channel still stops.
	in2, out2, stop2, done2 := make(chan os.Signal, 1), make(chan os.Signal), make(chan struct{}), make(chan struct{})
	go func() {
		relaySignals(in2, out2, stop2, io.Discard)
		close(done2)
	}()
	in2 <- syscall.SIGTERM
	time.Sleep(10 * time.Millisecond)
	close(stop2)
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked relaySignals did not return after stop")
	}
}

func TestExitStatus(t *testing.T) {
	for _, tc := range []struct {
		err   error
		code  int
		print bool
	}{
		{errors.New("x"), 125, true},
		{&exitError{code: 7}, 7, false},
		{&exitError{code: 1, err: errors.New("x")}, 1, true},
		{&runtime.InitError{ExitCode: 127, Message: "nf"}, 127, true},
		{&runtime.InitError{ExitCode: 0, Message: "bad"}, 125, true},
		{errors.Join(errors.New("ctx"), &runtime.InitError{ExitCode: 126, Message: "ne"}), 126, true},
	} {
		code, msg := exitStatus(tc.err)
		if code != tc.code || (msg != nil) != tc.print {
			t.Errorf("exitStatus(%v) = %d, %v", tc.err, code, msg)
		}
	}
}
