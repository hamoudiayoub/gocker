package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/security"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/volume"
)

// Phase 5 flags of `run`: -t, -v, --cap-add, --cap-drop, --security-opt.

// ttFixedTime is the creation time of the configs built by these tests.
var ttFixedTime = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func ttNoLookup(string) (string, bool) { return "", false }

// ttVolumeFakes replaces volume.ParseSpec, Store.Resolve and
// security.ParseCapability with simple stand-ins.
type ttVolumeFakes struct {
	mu         sync.Mutex
	resolveErr error
	resolved   []types.VolumeMount // as received
	// containersAtResolve is the number of stored containers at each Resolve.
	containersAtResolve []int
}

func ttInstallVolumeFakes(t *testing.T) *ttVolumeFakes {
	t.Helper()
	f := &ttVolumeFakes{}
	oldParse, oldResolve, oldCap := parseVolumeSpec, resolveVolume, parseCapability
	t.Cleanup(func() { parseVolumeSpec, resolveVolume, parseCapability = oldParse, oldResolve, oldCap })
	parseVolumeSpec = ttParseSpec
	parseCapability = ttParseCapability
	resolveVolume = func(m *types.VolumeMount) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.resolved = append(f.resolved, *m)
		list, _ := newStore().List()
		f.containersAtResolve = append(f.containersAtResolve, len(list))
		if f.resolveErr != nil {
			return f.resolveErr
		}
		if m.Name != "" {
			m.Source = "/vols/" + m.Name + "/_data"
		}
		return nil
	}
	return f
}

// ttParseSpec accepts "src:dst[:ro|:rw]" with an absolute dst; src is a
// host path when it starts with "/", else a volume name.
func ttParseSpec(spec string) (types.VolumeMount, error) {
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || !path.IsAbs(parts[1]) || parts[1] == "/" {
		return types.VolumeMount{}, fmt.Errorf("bad spec %q", spec)
	}
	m := types.VolumeMount{Destination: path.Clean(parts[1])}
	if strings.HasPrefix(parts[0], "/") {
		m.Source = parts[0]
	} else {
		m.Name = parts[0]
	}
	if len(parts) == 3 {
		switch parts[2] {
		case "ro":
			m.ReadOnly = true
		case "rw":
		default:
			return types.VolumeMount{}, fmt.Errorf("bad mode %q", parts[2])
		}
	}
	return m, nil
}

func ttParseCapability(name string) (string, error) {
	up := strings.ToUpper(name)
	if up == "ALL" {
		return "ALL", nil
	}
	up = strings.TrimPrefix(up, "CAP_")
	switch up {
	case "NET_ADMIN", "CHOWN", "SYS_ADMIN", "NET_RAW":
		return "CAP_" + up, nil
	}
	return "", fmt.Errorf("unknown capability %q", name)
}

func TestParseRunVolumes(t *testing.T) {
	ttInstallVolumeFakes(t)
	o, err := parseRunArgs([]string{"--rootfs", "/r", "-v", "/srv/data:/data", "--volume", "cache:/var/cache:ro",
		"-v", "/etc/app.conf:/etc/app.conf:rw", "sh"})
	if err != nil {
		t.Fatal(err)
	}
	want := []types.VolumeMount{
		{Source: "/srv/data", Destination: "/data"},
		{Name: "cache", Destination: "/var/cache", ReadOnly: true},
		{Source: "/etc/app.conf", Destination: "/etc/app.conf"},
	}
	if !reflect.DeepEqual(o.mounts, want) {
		t.Errorf("mounts = %+v, want %+v", o.mounts, want)
	}
	cfg, err := o.buildConfig(ttFixedTime, ttNoLookup, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Volumes, want) {
		t.Errorf("config volumes = %+v, want %+v", cfg.Volumes, want)
	}

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"-v", "relative:"}, `-v/--volume: bad spec "relative:"`},
		{[]string{"-v", "/a:/b:rx"}, `-v/--volume: bad mode "rx"`},
		{[]string{"-v", "/a:/data", "-v", "b:/data/"}, `-v/--volume "b:/data/": duplicate mount point /data`},
		{[]string{"-v", "/a:/x/../data", "-v", "/b:/data"}, "duplicate mount point /data"},
	} {
		argv := append(append([]string{"--rootfs", "/r"}, tc.argv...), "sh")
		if _, err := parseRunArgs(argv); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseRunArgs(%q) error = %v, want it to contain %q", argv, err, tc.want)
		}
	}
}

func TestParseRunSecurity(t *testing.T) {
	ttInstallVolumeFakes(t)
	o, err := parseRunArgs([]string{"--rootfs", "/r", "--cap-add", "net_admin", "--cap-add", "CAP_SYS_ADMIN",
		"--cap-drop", "all", "--cap-drop", "Chown", "sh"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"CAP_NET_ADMIN", "CAP_SYS_ADMIN"}; !reflect.DeepEqual(o.capAdd, want) {
		t.Errorf("capAdd = %q, want %q", o.capAdd, want)
	}
	if want := []string{"ALL", "CAP_CHOWN"}; !reflect.DeepEqual(o.capDrop, want) {
		t.Errorf("capDrop = %q, want %q", o.capDrop, want)
	}
	cfg, err := o.buildConfig(ttFixedTime, ttNoLookup, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.CapAdd, o.capAdd) || !reflect.DeepEqual(cfg.CapDrop, o.capDrop) {
		t.Errorf("config caps = %q / %q", cfg.CapAdd, cfg.CapDrop)
	}

	// Defaults: nothing to adjust, the secure zero values.
	o, err = parseRunArgs([]string{"--rootfs", "/r", "sh"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = o.buildConfig(ttFixedTime, ttNoLookup, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CapAdd != nil || cfg.CapDrop != nil || cfg.Seccomp != "" || cfg.AllowNewPrivileges || cfg.Volumes != nil || cfg.TTY {
		t.Errorf("default config = %+v", cfg)
	}

	for _, tc := range []struct {
		opts    []string
		seccomp string
		allow   bool
	}{
		{[]string{"seccomp=unconfined"}, "unconfined", false},
		{[]string{"seccomp:unconfined"}, "unconfined", false},
		{[]string{"no-new-privileges"}, "", false},
		{[]string{"no-new-privileges=true"}, "", false},
		{[]string{"no-new-privileges=false"}, "", true},
		{[]string{"no-new-privileges:false"}, "", true},
		{[]string{"no-new-privileges=0"}, "", true},
		{[]string{"no-new-privileges=false", "no-new-privileges"}, "", false},
		{[]string{"no-new-privileges=false", "seccomp=unconfined"}, "unconfined", true},
	} {
		argv := []string{"--rootfs", "/r"}
		for _, opt := range tc.opts {
			argv = append(argv, "--security-opt", opt)
		}
		o, err := parseRunArgs(append(argv, "sh"))
		if err != nil {
			t.Errorf("%q: %v", tc.opts, err)
			continue
		}
		cfg, _ := o.buildConfig(ttFixedTime, ttNoLookup, nil)
		if cfg.Seccomp != tc.seccomp || cfg.AllowNewPrivileges != tc.allow {
			t.Errorf("%q: Seccomp %q, AllowNewPrivileges %v; want %q, %v", tc.opts, cfg.Seccomp, cfg.AllowNewPrivileges, tc.seccomp, tc.allow)
		}
	}

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"--cap-add", "frobnicate"}, `--cap-add: unknown capability "frobnicate"`},
		{[]string{"--cap-drop", ""}, `--cap-drop: unknown capability ""`},
		{[]string{"--security-opt", "seccomp=/etc/profile.json"}, "only seccomp=unconfined is supported"},
		{[]string{"--security-opt", "seccomp"}, "only seccomp=unconfined is supported"},
		{[]string{"--security-opt", "no-new-privileges=maybe"}, "no-new-privileges takes true or false"},
		{[]string{"--security-opt", "label=disable"}, `invalid --security-opt "label=disable"`},
		{[]string{"--security-opt", ""}, `invalid --security-opt ""`},
	} {
		argv := append(append([]string{"--rootfs", "/r"}, tc.argv...), "sh")
		if _, err := parseRunArgs(argv); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseRunArgs(%q) error = %v, want it to contain %q", argv, err, tc.want)
		}
	}
}

// TestParseRunRealParsers goes through the real volume.ParseSpec and
// security.ParseCapability (skipped while they are not implemented).
func TestParseRunRealParsers(t *testing.T) {
	if _, err := volume.ParseSpec("/a:/b"); err != nil && strings.Contains(err.Error(), "not implemented") {
		t.Skip("volume.ParseSpec not implemented yet")
	}
	if _, err := security.ParseCapability("chown"); err != nil && strings.Contains(err.Error(), "not implemented") {
		t.Skip("security.ParseCapability not implemented yet")
	}
	o, err := parseRunArgs([]string{"--rootfs", "/r", "-v", "/srv:/data:ro", "-v", "vol1:/cache",
		"--cap-add", "net_admin", "--cap-drop", "ALL", "sh"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.mounts) != 2 || o.mounts[0].Source != "/srv" || o.mounts[0].Destination != "/data" || !o.mounts[0].ReadOnly ||
		o.mounts[1].Name != "vol1" || o.mounts[1].Source != "" || o.mounts[1].Destination != "/cache" || o.mounts[1].ReadOnly {
		t.Errorf("mounts = %+v", o.mounts)
	}
	if !reflect.DeepEqual(o.capAdd, []string{"CAP_NET_ADMIN"}) || !reflect.DeepEqual(o.capDrop, []string{"ALL"}) {
		t.Errorf("caps = %q / %q", o.capAdd, o.capDrop)
	}
	for _, argv := range [][]string{
		{"-v", "rel/path:/data"},
		{"-v", "/a:relative"},
		{"-v", "/a:/"},
		{"-v", "/a:/b", "-v", "/c:/b"},
		{"--cap-add", "NOT_A_CAP"},
	} {
		if _, err := parseRunArgs(append(append([]string{"--rootfs", "/r"}, argv...), "sh")); err == nil {
			t.Errorf("parseRunArgs(%q) succeeded, want an error", argv)
		}
	}
}

func TestRunVolumesResolvedBeforeCreate(t *testing.T) {
	store := setRoot(t)
	installFakeShim(t)
	fv := ttInstallVolumeFakes(t)
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "-v", "data:/data", "-v", "/srv:/srv:ro", "true")
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if len(fv.resolved) != 2 || !reflect.DeepEqual(fv.containersAtResolve, []int{0, 0}) {
		t.Errorf("resolved %+v with %v containers stored; want both before the container is created", fv.resolved, fv.containersAtResolve)
	}
	cfg := onlyContainer(t, store).Config
	want := []types.VolumeMount{
		{Name: "data", Source: "/vols/data/_data", Destination: "/data"},
		{Source: "/srv", Destination: "/srv", ReadOnly: true},
	}
	if !reflect.DeepEqual(cfg.Volumes, want) {
		t.Errorf("stored volumes = %+v, want %+v", cfg.Volumes, want)
	}
}

func TestRunVolumeErrors(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	fv := ttInstallVolumeFakes(t)
	fv.resolveErr = errors.New("stat /nope: no such file or directory")
	code, stdout, stderr := runCLI("run", "--rootfs", t.TempDir(), "-v", "/nope:/data", "true")
	if code != 125 || stdout != "" || stderr != "gocker: -v/--volume /nope:/data: stat /nope: no such file or directory\n" {
		t.Errorf("resolve error: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI("run", "--rootfs", t.TempDir(), "-v", "/a:/data", "-v", "/b:/data", "true")
	if code != 125 || !strings.Contains(stderr, "duplicate mount point /data") || !strings.Contains(stderr, "See 'gocker run --help'.") {
		t.Errorf("duplicate: code %d, stderr %q", code, stderr)
	}
	if list, _ := store.List(); len(list) != 0 || len(f.runOpts) != 0 {
		t.Errorf("%d containers created, shim run %d times", len(list), len(f.runOpts))
	}
}

func TestRunSecurityUsageErrors(t *testing.T) {
	setRoot(t)
	installFakeShim(t)
	ttInstallVolumeFakes(t)
	for _, argv := range [][]string{
		{"--cap-add", "bogus"},
		{"--security-opt", "seccomp=profile.json"},
		{"--security-opt", "apparmor=unconfined"},
	} {
		args := append(append([]string{"run", "--rootfs", t.TempDir()}, argv...), "true")
		code, stdout, stderr := runCLI(args...)
		if code != 125 || stdout != "" || !strings.Contains(stderr, "See 'gocker run --help'.") {
			t.Errorf("%q: code %d, stdout %q, stderr %q; want a usage error", argv, code, stdout, stderr)
		}
	}
}

func TestRunTTYFlagCombos(t *testing.T) {
	for _, tc := range []struct {
		flags            []string
		tty, interactive bool
	}{
		{nil, false, false},
		{[]string{"-t"}, true, false},
		{[]string{"-i"}, false, true},
		{[]string{"-it"}, true, true},
		{[]string{"-t", "-i"}, true, true},
		{[]string{"--tty", "--interactive"}, true, true},
	} {
		store := setRoot(t)
		f := installFakeShim(t)
		var got shim.Options
		f.run = func(o shim.Options) (int, error) {
			got = o
			io.WriteString(o.Stdout, "out\n")
			return 0, nil
		}
		args := append(append([]string{"run", "--rootfs", t.TempDir()}, tc.flags...), "sh")
		code, stdout, stderr := runCLI(args...)
		if code != 0 || stdout != "out\n" {
			t.Errorf("%q: code %d, stdout %q, stderr %q", tc.flags, code, stdout, stderr)
			continue
		}
		cfg := onlyContainer(t, store).Config
		if cfg.TTY != tc.tty || cfg.Interactive != tc.interactive {
			t.Errorf("%q: TTY %v, Interactive %v; want %v, %v", tc.flags, cfg.TTY, cfg.Interactive, tc.tty, tc.interactive)
		}
		if (got.Stdin != nil) != tc.interactive {
			t.Errorf("%q: stdin attached = %v, want %v", tc.flags, got.Stdin != nil, tc.interactive)
		}
		// The test streams are not terminals: no size sync.
		if got.Terminal != nil {
			t.Errorf("%q: Terminal = %v, want nil", tc.flags, got.Terminal)
		}
	}
}

func TestRunDetachedTTY(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	code, stdout, stderr := runCLI("run", "-dt", "--rootfs", t.TempDir(), "sh")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	cfg := onlyContainer(t, store).Config
	if !cfg.TTY || !cfg.Detach || cfg.Interactive || stdout != cfg.ID+"\n" || len(f.spawned) != 1 {
		t.Errorf("config %+v, stdout %q, spawned %q", cfg, stdout, f.spawned)
	}
}

func TestSetupTerminalWithoutTerminal(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	for _, cfg := range []*types.ContainerConfig{{TTY: false, Interactive: true}, {TTY: true, Interactive: true}} {
		term, restore, err := setupTerminal(cfg.TTY, cfg.Interactive, streams{in: devNull, out: devNull, err: devNull})
		if err != nil || term != nil || restore == nil {
			t.Errorf("TTY %v: term %v, err %v", cfg.TTY, term, err)
			continue
		}
		restore()
	}
}
