package cli

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func sha(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// testImage is a stored image with the given runtime config.
func testImage(cfg types.ImageConfig) *types.Image {
	return &types.Image{
		Repository:     "docker.io/library/alpine",
		Tag:            "3.20",
		ManifestDigest: sha("m"),
		ConfigDigest:   sha("c"),
		DiffIDs:        []string{sha("1"), sha("2")},
		Config:         cfg,
		Size:           3_600_000,
		Platform:       "linux/amd64",
		Created:        time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func TestRunCommandMerge(t *testing.T) {
	ep := []string{"/entry", "--flag"}
	cmd := []string{"serve", "-v"}
	for _, tc := range []struct {
		name string
		argv []string // flags and arguments after IMAGE
		ic   types.ImageConfig
		want []string
		err  string
	}{
		{"entrypoint + cmd", nil, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, []string{"/entry", "--flag", "serve", "-v"}, ""},
		{"user command replaces cmd", []string{"version"}, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, []string{"/entry", "--flag", "version"}, ""},
		{"cmd only", nil, types.ImageConfig{Cmd: cmd}, []string{"serve", "-v"}, ""},
		{"user command, no entrypoint", []string{"ls", "-l"}, types.ImageConfig{Cmd: cmd}, []string{"ls", "-l"}, ""},
		{"entrypoint only", nil, types.ImageConfig{Entrypoint: ep}, []string{"/entry", "--flag"}, ""},
		{"entrypoint + user command", []string{"x"}, types.ImageConfig{Entrypoint: ep}, []string{"/entry", "--flag", "x"}, ""},
		{"--entrypoint drops the image cmd", []string{"--entrypoint", "/bin/sh"}, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, []string{"/bin/sh"}, ""},
		{"--entrypoint + user command", []string{"--entrypoint", "/bin/sh", "-c", "id"}, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, []string{"/bin/sh", "-c", "id"}, ""},
		{"--entrypoint is one argument", []string{"--entrypoint", "sh -c"}, types.ImageConfig{}, []string{"sh -c"}, ""},
		{"--entrypoint without image entrypoint", []string{"--entrypoint", "/probe"}, types.ImageConfig{Cmd: cmd}, []string{"/probe"}, ""},
		{"empty --entrypoint + user command", []string{"--entrypoint", "", "ls"}, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, []string{"ls"}, ""},
		{"empty --entrypoint alone", []string{"--entrypoint", ""}, types.ImageConfig{Entrypoint: ep, Cmd: cmd}, nil, "no command specified"},
		{"nothing", nil, types.ImageConfig{}, nil, "no command specified"},
		{"empty first argument after an entrypoint", []string{""}, types.ImageConfig{Entrypoint: ep}, []string{"/entry", "--flag", ""}, ""},
		{"empty program", []string{"", "x"}, types.ImageConfig{}, nil, "the command must not be empty"},
		{"flags after IMAGE belong to the command", []string{"-e", "A=1"}, types.ImageConfig{Entrypoint: ep}, []string{"/entry", "--flag", "-e", "A=1"}, ""},
	} {
		// --entrypoint is a run flag: it goes before IMAGE.
		var flags, rest []string
		if len(tc.argv) >= 2 && tc.argv[0] == "--entrypoint" {
			flags, rest = tc.argv[:2], tc.argv[2:]
		} else {
			rest = tc.argv
		}
		argv := append(append(append([]string(nil), flags...), "img"), rest...)
		o, err := parseRunArgs(argv)
		if err != nil {
			t.Errorf("%s: parseRunArgs(%q): %v", tc.name, argv, err)
			continue
		}
		if o.image != "img" {
			t.Errorf("%s: image = %q", tc.name, o.image)
		}
		got, err := o.command(tc.ic)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: command = %q, %v; want error %q", tc.name, got, err, tc.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: command = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}

	// --rootfs: no image; --entrypoint prefixes the command.
	o, err := parseRunArgs([]string{"--rootfs", "/r", "--entrypoint", "/probe", "pid"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := o.command(types.ImageConfig{}); err != nil || !reflect.DeepEqual(got, []string{"/probe", "pid"}) {
		t.Errorf("--rootfs --entrypoint: %q, %v", got, err)
	}
	if o.image != "" {
		t.Errorf("--rootfs: image = %q", o.image)
	}
}

func TestBuildEnvWithImage(t *testing.T) {
	host := map[string]string{"TERM": "xterm"}
	lookup := func(k string) (string, bool) { v, ok := host[k]; return v, ok }
	for _, tc := range []struct {
		name     string
		imageEnv []string
		flags    []string
		want     []string
	}{
		{"image env", []string{"PATH=/opt/bin:/bin", "LANG=C.UTF-8", "PY=3.12"}, nil,
			[]string{"PATH=/opt/bin:/bin", "HOSTNAME=abc", "LANG=C.UTF-8", "PY=3.12"}},
		{"-e overrides in place", []string{"A=1", "B=2"}, []string{"A=9", "C=3"},
			[]string{"PATH=" + defaultPath, "HOSTNAME=abc", "A=9", "B=2", "C=3"}},
		{"-e PATH beats the image PATH", []string{"PATH=/img"}, []string{"PATH=/mine"},
			[]string{"PATH=/mine", "HOSTNAME=abc"}},
		{"image HOSTNAME kept", []string{"HOSTNAME=fromimage"}, nil,
			[]string{"PATH=" + defaultPath, "HOSTNAME=fromimage"}},
		{"bare KEY copies the host or keeps the image value", []string{"TERM=dumb", "X=img"}, []string{"TERM", "X"},
			[]string{"PATH=" + defaultPath, "HOSTNAME=abc", "TERM=xterm", "X=img"}},
		{"malformed image entries skipped", []string{"NOEQUALS", "=v", "OK=1", "BAD=\x00"}, nil,
			[]string{"PATH=" + defaultPath, "HOSTNAME=abc", "OK=1"}},
		{"image HOME kept, none added", []string{"HOME=/home/app"}, nil,
			[]string{"PATH=" + defaultPath, "HOSTNAME=abc", "HOME=/home/app"}},
	} {
		got, err := buildEnv(tc.imageEnv, tc.flags, "abc", lookup)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: buildEnv = %q, %v\nwant %q", tc.name, got, err, tc.want)
		}
	}
}

func TestBuildConfigFromImage(t *testing.T) {
	img := testImage(types.ImageConfig{
		Env:        []string{"PATH=/usr/bin:/bin", "APP=1"},
		Entrypoint: []string{"/probe"},
		Cmd:        []string{"pid"},
		WorkingDir: "/srv/app/",
		User:       "app:staff",
		StopSignal: "SIGQUIT",
	})
	lookup := func(string) (string, bool) { return "", false }
	now := time.Now()

	o, err := parseRunArgs([]string{"--name", "web", "alpine:3.20"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := o.buildConfig(now, lookup, img)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Image != "alpine:3.20" || cfg.ImageDigest != sha("m") || !reflect.DeepEqual(cfg.DiffIDs, img.DiffIDs) ||
		cfg.RootfsDir != "" || cfg.Name != "web" {
		t.Errorf("image fields: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Args, []string{"/probe", "pid"}) {
		t.Errorf("args = %q", cfg.Args)
	}
	if want := []string{"PATH=/usr/bin:/bin", "HOSTNAME=" + cfg.ID[:12], "APP=1"}; !reflect.DeepEqual(cfg.Env, want) {
		t.Errorf("env = %q, want %q", cfg.Env, want)
	}
	if cfg.WorkingDir != "/srv/app" || cfg.User != "app:staff" || cfg.StopSignal != "SIGQUIT" {
		t.Errorf("workdir %q, user %q, stop signal %q", cfg.WorkingDir, cfg.User, cfg.StopSignal)
	}
	// The config owns its layer list.
	cfg.DiffIDs[0] = "changed"
	if img.DiffIDs[0] == "changed" {
		t.Error("DiffIDs shared with the image")
	}

	// Flags override the image.
	o, err = parseRunArgs([]string{"-w", "/tmp", "-u", "1000:1000", "-e", "APP=2", "--hostname", "box", "alpine:3.20", "env"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = o.buildConfig(now, lookup, img)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WorkingDir != "/tmp" || cfg.User != "1000:1000" || !reflect.DeepEqual(cfg.Args, []string{"/probe", "env"}) {
		t.Errorf("overrides: workdir %q, user %q, args %q", cfg.WorkingDir, cfg.User, cfg.Args)
	}
	if want := []string{"PATH=/usr/bin:/bin", "HOSTNAME=box", "APP=2"}; !reflect.DeepEqual(cfg.Env, want) {
		t.Errorf("env = %q, want %q", cfg.Env, want)
	}

	// An empty -u keeps the image user; a relative image WorkingDir is made absolute.
	img.Config.WorkingDir = "data"
	o, err = parseRunArgs([]string{"-u", "", "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err = o.buildConfig(now, lookup, img); err != nil || cfg.User != "app:staff" || cfg.WorkingDir != "/data" {
		t.Errorf("empty -u: %+v, %v", cfg, err)
	}

	// No command at all.
	img.Config.Entrypoint, img.Config.Cmd = nil, nil
	if _, err := o.buildConfig(now, lookup, img); err == nil || err.Error() != "no command specified" {
		t.Errorf("buildConfig without a command = %v", err)
	}
}

func TestRunImageStored(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	f.images.stored["alpine:3.20"] = testImage(types.ImageConfig{Cmd: []string{"/bin/sh"}, StopSignal: "SIGINT"})
	f.run = func(o shim.Options) (int, error) {
		io.WriteString(o.Stdout, "container output\n")
		return 0, nil
	}
	code, stdout, stderr := runCLI("run", "--rm", "alpine:3.20", "echo", "hi")
	if code != 0 || stdout != "container output\n" || stderr != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if len(f.images.pulls) != 0 || !reflect.DeepEqual(f.images.gets, []string{"alpine:3.20"}) {
		t.Errorf("gets %q, pulls %q: a stored image is not pulled", f.images.gets, f.images.pulls)
	}
	cfg := onlyContainer(t, store).Config
	if cfg.Image != "alpine:3.20" || cfg.RootfsDir != "" || cfg.StopSignal != "SIGINT" || !cfg.AutoRemove ||
		!reflect.DeepEqual(cfg.Args, []string{"echo", "hi"}) || len(cfg.DiffIDs) != 2 {
		t.Errorf("config = %+v", cfg)
	}
}

func TestRunImageAutoPull(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	f.images.remote["alpine"] = testImage(types.ImageConfig{Cmd: []string{"/bin/sh"}})
	f.images.progress = "latest: Pulling from library/alpine\nabc: Pull complete\n"
	f.run = func(o shim.Options) (int, error) {
		io.WriteString(o.Stdout, "only this\n")
		return 7, nil
	}
	code, stdout, stderr := runCLI("run", "alpine")
	if code != 7 {
		t.Fatalf("code %d (stderr %q)", code, stderr)
	}
	if stdout != "only this\n" {
		t.Errorf("stdout = %q: it must carry only the container output", stdout)
	}
	if want := "Unable to find image 'alpine:latest' locally\n" + f.images.progress; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	if !reflect.DeepEqual(f.images.pulls, []string{"alpine"}) {
		t.Errorf("pulls = %q", f.images.pulls)
	}
	if cfg := onlyContainer(t, store).Config; cfg.Image != "alpine" || !reflect.DeepEqual(cfg.Args, []string{"/bin/sh"}) {
		t.Errorf("config = %+v", cfg)
	}

	// Second run: stored now, no pull.
	f.images.pulls = nil
	if code, _, stderr := runCLI("run", "alpine"); code != 7 || stderr != "" || len(f.images.pulls) != 0 {
		t.Errorf("second run: code %d, stderr %q, pulls %q", code, stderr, f.images.pulls)
	}
}

func TestRunImageDetachedAutoPull(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	ref := "127.0.0.1:5000/probe:1"
	f.images.remote[ref] = testImage(types.ImageConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"sleep", "100"}})
	f.images.progress = "1: Pulling from probe\n"
	code, stdout, stderr := runCLI("run", "-d", ref)
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	c := onlyContainer(t, store)
	if stdout != c.Config.ID+"\n" {
		t.Errorf("stdout = %q, want only the ID", stdout)
	}
	if want := "Unable to find image '" + ref + "' locally\n1: Pulling from probe\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	if c.Config.Image != ref || !reflect.DeepEqual(f.spawned, []string{c.Config.ID}) {
		t.Errorf("config %+v, spawned %q", c.Config, f.spawned)
	}
}

func TestRunImageErrors(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)

	// Pull failure: 125, nothing created.
	code, stdout, stderr := runCLI("run", "nosuch:1")
	if code != 125 || stdout != "" ||
		stderr != "Unable to find image 'nosuch:1' locally\ngocker: manifest unknown: nosuch:1\n" {
		t.Errorf("pull failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// Get failure other than not found: no pull.
	f.images.getErr = errors.New("read images/alpine/latest: permission denied")
	code, _, stderr = runCLI("run", "alpine")
	if code != 125 || stderr != "gocker: read images/alpine/latest: permission denied\n" || len(f.images.pulls) != 1 {
		t.Errorf("get failure: code %d, stderr %q, pulls %q", code, stderr, f.images.pulls)
	}
	f.images.getErr = nil

	// An image without Entrypoint or Cmd needs a command.
	f.images.stored["scratch:1"] = testImage(types.ImageConfig{})
	code, _, stderr = runCLI("run", "scratch:1")
	if code != 125 || stderr != "gocker: no command specified\nSee 'gocker run --help'.\n" {
		t.Errorf("no command: code %d, stderr %q", code, stderr)
	}

	if len(f.runOpts) != 0 || len(f.spawned) != 0 {
		t.Error("shim started despite the errors")
	}
	if list, _ := newStore().List(); len(list) != 0 {
		t.Errorf("%d containers created", len(list))
	}
}

func TestPull(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	f.images.remote["alpine:3.20"] = testImage(types.ImageConfig{})
	f.images.progress = "3.20: Pulling from library/alpine\n"
	code, stdout, stderr := runCLI("pull", "alpine:3.20")
	if code != 0 || stderr != "" || stdout != "3.20: Pulling from library/alpine\ndocker.io/library/alpine:3.20\n" {
		t.Errorf("pull: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	f.images.remote["127.0.0.1:5000/a/b:v1"] = testImage(types.ImageConfig{})
	f.images.progress = ""
	if code, stdout, _ := runCLI("pull", "127.0.0.1:5000/a/b:v1"); code != 0 || stdout != "127.0.0.1:5000/a/b:v1\n" {
		t.Errorf("pull local registry: code %d, stdout %q", code, stdout)
	}

	// Failures exit 1 with the error.
	code, stdout, stderr = runCLI("pull", "nosuch")
	if code != 1 || stdout != "" || stderr != "gocker: manifest unknown: nosuch\n" {
		t.Errorf("pull failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	n := len(f.images.pulls)
	code, _, stderr = runCLI("pull", "alpine:bad!tag")
	if code != 1 || !strings.HasPrefix(stderr, "gocker: ") || len(f.images.pulls) != n {
		t.Errorf("invalid reference: code %d, stderr %q, pulled %q", code, stderr, f.images.pulls[n:])
	}
}

func TestImages(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	list := []types.Image{
		{Repository: "127.0.0.1:5000/probe", Tag: "1", ConfigDigest: sha("a"), Size: 1_500_000, Created: now.Add(-2 * time.Hour)},
		{Repository: "docker.io/bitnami/redis", Tag: "7", ConfigDigest: sha("b"), Size: 123_456_789, Created: now.Add(-21 * 24 * time.Hour)},
		{Repository: "docker.io/library/alpine", Tag: "3.20", ConfigDigest: sha("c"), Size: 3_623_844, Created: now.Add(-3 * 24 * time.Hour)},
		{Repository: "docker.io/library/alpine", Tag: "latest", ConfigDigest: sha("c"), Size: 3_623_844, Created: now.Add(-3 * 24 * time.Hour)},
		{Repository: "docker.io/library/nginx", Tag: "", ConfigDigest: sha("d"), Size: 512},
	}
	var out bytes.Buffer
	if err := listImages(&out, list, false, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("images:\n%s", out.String())
	want := "" +
		"REPOSITORY             TAG      IMAGE ID       CREATED       SIZE\n" +
		"127.0.0.1:5000/probe   1        aaaaaaaaaaaa   2 hours ago   1.5MB\n" +
		"bitnami/redis          7        bbbbbbbbbbbb   3 weeks ago   123MB\n" +
		"alpine                 3.20     cccccccccccc   3 days ago    3.62MB\n" +
		"alpine                 latest   cccccccccccc   3 days ago    3.62MB\n" +
		"nginx                  <none>   dddddddddddd   N/A           512B\n"
	if out.String() != want {
		t.Errorf("images =\n%s\nwant\n%s", out.String(), want)
	}

	out.Reset()
	if err := listImages(&out, list, true, now); err != nil {
		t.Fatal(err)
	}
	if want := "aaaaaaaaaaaa\nbbbbbbbbbbbb\ncccccccccccc\ndddddddddddd\n"; out.String() != want {
		t.Errorf("images -q = %q, want %q (each ID once)", out.String(), want)
	}

	// Through the command.
	setRoot(t)
	f := installFakeShim(t)
	code, stdout, stderr := runCLI("images")
	if code != 0 || strings.TrimSpace(stdout) != "REPOSITORY   TAG   IMAGE ID   CREATED   SIZE" || stderr != "" {
		t.Errorf("no images: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	f.images.list = list
	if code, stdout, _ := runCLI("images", "-q"); code != 0 || len(strings.Fields(stdout)) != 4 {
		t.Errorf("images -q: code %d, stdout %q", code, stdout)
	}
	f.images.listErr = errors.New("permission denied")
	if code, stdout, stderr := runCLI("images"); code != 1 || stdout != "" || stderr != "gocker: list images: permission denied\n" {
		t.Errorf("list failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestDecimalSize(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{0, "0B"},
		{1, "1B"},
		{999, "999B"},
		{1000, "1kB"},
		{1500, "1.5kB"},
		{999_499, "999kB"},
		{999_999, "1MB"}, // Docker prints "1e+03kB"
		{7_800_000, "7.8MB"},
		{7_812_345, "7.81MB"},
		{123_456_789, "123MB"},
		{1_234_567_890, "1.23GB"},
		{5_000_000_000_000, "5TB"},
	} {
		if got := decimalSize(tc.n); got != tc.want {
			t.Errorf("decimalSize(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

func TestImageColumns(t *testing.T) {
	for in, want := range map[string]string{
		"docker.io/library/alpine":      "alpine",
		"docker.io/library/foo/bar":     "library/foo/bar",
		"docker.io/bitnami/redis":       "bitnami/redis",
		"ghcr.io/org/app":               "ghcr.io/org/app",
		"localhost:5000/probe":          "localhost:5000/probe",
		"127.0.0.1:41234/selfcheck/img": "127.0.0.1:41234/selfcheck/img",
	} {
		if got := familiarRepository(in); got != want {
			t.Errorf("familiarRepository(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"3.20": "3.20", "latest": "latest", "": "<none>", sha("e"): "<none>"} {
		if got := imageTag(in); got != want {
			t.Errorf("imageTag(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{sha("f"): "ffffffffffff", "sha256:abc": "abc", "": ""} {
		if got := imageID(in); got != want {
			t.Errorf("imageID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPsShowsImage(t *testing.T) {
	store := setRoot(t)
	installFakeShim(t)
	cfg := &types.ContainerConfig{
		ID: fullID("ab"), Name: "web", Image: "alpine:3.20", Args: []string{"/bin/sh"},
		Hostname: "x", NetworkMode: types.NetworkNone, CreatedAt: time.Now(),
	}
	if _, err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI("ps", "-a")
	rows := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if code != 0 || len(rows) != 2 || !strings.HasPrefix(rows[1], "ab0000000000   alpine:3.20   ") {
		t.Errorf("ps -a: code %d\n%s", code, stdout)
	}
}
