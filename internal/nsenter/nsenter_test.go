package nsenter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestValidateOptions(t *testing.T) {
	ok := func() ExecOptions { return ExecOptions{ID: "abc", Args: []string{"sh"}} }
	tests := []struct {
		name    string
		mutate  func(*ExecOptions)
		wantErr string
	}{
		{"minimal", func(*ExecOptions) {}, ""},
		{"no id", func(o *ExecOptions) { o.ID = "" }, "no container ID"},
		{"no args", func(o *ExecOptions) { o.Args = nil }, "no command"},
		{"empty command", func(o *ExecOptions) { o.Args = []string{"", "x"} }, "no command"},
		{"NUL in an argument", func(o *ExecOptions) { o.Args = []string{"sh", "a\x00b"} }, "NUL"},
		{"env ok", func(o *ExecOptions) { o.Env = []string{"A=1", "B=", "C=x=y"} }, ""},
		{"env without =", func(o *ExecOptions) { o.Env = []string{"A"} }, "want KEY=VALUE"},
		{"env empty name", func(o *ExecOptions) { o.Env = []string{"=1"} }, "empty name"},
		{"env NUL", func(o *ExecOptions) { o.Env = []string{"A=\x00"} }, "NUL"},
		{"relative workdir", func(o *ExecOptions) { o.WorkingDir = "tmp" }, "absolute path"},
		{"absolute workdir", func(o *ExecOptions) { o.WorkingDir = "/tmp/../srv/" }, ""},
		{"user with NUL", func(o *ExecOptions) { o.User = "a\x00" }, "invalid user"},
		{"user", func(o *ExecOptions) { o.User = "1000:1000" }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := ok()
			tt.mutate(&o)
			err := validateOptions(&o)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}

	o := ok()
	o.WorkingDir = "/tmp/../srv/"
	if err := validateOptions(&o); err != nil || o.WorkingDir != "/srv" {
		t.Errorf("WorkingDir = %q (%v), want it cleaned to /srv", o.WorkingDir, err)
	}
}

func TestExecRejectsInvalidOptions(t *testing.T) {
	// Validation comes first: nothing is loaded or joined.
	code, err := Exec(ExecOptions{ID: "x"})
	if code != -1 || err == nil || !strings.Contains(err.Error(), "no command") {
		t.Errorf("Exec without a command = %d, %v", code, err)
	}
}

func TestMergeEnv(t *testing.T) {
	base := []string{"PATH=/bin", "HOSTNAME=box", "A=1", "malformed", "=x"}
	extra := []string{"A=2", "B=3", "PATH=/usr/bin", "B=4", "C="}
	got := mergeEnv(base, extra)
	want := []string{"PATH=/usr/bin", "HOSTNAME=box", "A=2", "B=4", "C="}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mergeEnv = %q, want %q", got, want)
	}
	if base[0] != "PATH=/bin" || extra[0] != "A=2" {
		t.Error("mergeEnv modified its arguments")
	}
	if got := mergeEnv(nil, nil); len(got) != 0 {
		t.Errorf("mergeEnv(nil, nil) = %q", got)
	}
}

func TestWithHome(t *testing.T) {
	env := []string{"PATH=/bin"}
	got := withHome(env, "/root")
	if !reflect.DeepEqual(got, []string{"PATH=/bin", "HOME=/root"}) {
		t.Errorf("withHome = %q", got)
	}
	if len(env) != 1 {
		t.Error("withHome modified its argument")
	}
	explicit := []string{"HOME=", "PATH=/bin"}
	if got := withHome(explicit, "/root"); !reflect.DeepEqual(got, explicit) {
		t.Errorf("withHome with an explicit HOME = %q", got)
	}
}

func testConfig() *types.ContainerConfig {
	return &types.ContainerConfig{
		ID:          strings.Repeat("ab", 32),
		Name:        "web",
		Args:        []string{"nginx", "-g", "daemon off;"},
		Env:         []string{"PATH=/usr/sbin:/usr/bin", "HOSTNAME=web", "MODE=prod"},
		WorkingDir:  "/srv",
		User:        "www",
		Hostname:    "web",
		NetworkMode: types.NetworkBridge,
		CapAdd:      []string{"CAP_NET_ADMIN"},
		CapDrop:     []string{"CAP_CHOWN"},
		Seccomp:     "unconfined",
	}
}

func TestBuildSpec(t *testing.T) {
	cfg := testConfig()
	spec := buildSpec(cfg, ExecOptions{ID: cfg.ID, Args: []string{"sh", "-c", "id"}, Env: []string{"MODE=debug", "X=1"}})
	c := spec.Config
	if !reflect.DeepEqual(c.Args, []string{"sh", "-c", "id"}) {
		t.Errorf("Args = %q", c.Args)
	}
	if want := []string{"PATH=/usr/sbin:/usr/bin", "HOSTNAME=web", "MODE=debug", "X=1"}; !reflect.DeepEqual(c.Env, want) {
		t.Errorf("Env = %q, want %q", c.Env, want)
	}
	if c.WorkingDir != "/srv" || c.User != "www" || c.TTY || c.Interactive {
		t.Errorf("defaults from the container: WorkingDir %q User %q TTY %v Interactive %v", c.WorkingDir, c.User, c.TTY, c.Interactive)
	}
	// The container's security settings go to the helper unchanged.
	if c.ID != cfg.ID || !reflect.DeepEqual(c.CapAdd, cfg.CapAdd) || !reflect.DeepEqual(c.CapDrop, cfg.CapDrop) ||
		c.Seccomp != "unconfined" || c.AllowNewPrivileges {
		t.Errorf("security settings not passed on: %+v", c)
	}
	if spec.CgroupNS {
		t.Error("CgroupNS is set by runInTarget, not buildSpec")
	}
	// The container's config is not modified.
	if !reflect.DeepEqual(cfg, testConfig()) {
		t.Errorf("buildSpec modified the container config: %+v", cfg)
	}

	spec = buildSpec(cfg, ExecOptions{Args: []string{"id"}, WorkingDir: "/tmp", User: "1000:1000", TTY: true, Stdin: strings.NewReader("")})
	if c := spec.Config; c.WorkingDir != "/tmp" || c.User != "1000:1000" || !c.TTY || !c.Interactive {
		t.Errorf("overrides: WorkingDir %q User %q TTY %v Interactive %v", c.WorkingDir, c.User, c.TTY, c.Interactive)
	}

	bare := &types.ContainerConfig{ID: cfg.ID}
	if c := buildSpec(bare, ExecOptions{Args: []string{"id"}}).Config; c.WorkingDir != "/" || c.User != "" || len(c.Env) != 0 {
		t.Errorf("bare container: WorkingDir %q User %q Env %q, want /, root, empty", c.WorkingDir, c.User, c.Env)
	}
}

func TestSpecJSONRoundTrip(t *testing.T) {
	spec := buildSpec(testConfig(), ExecOptions{Args: []string{"env"}, Env: []string{"A=é\n\"x\""}})
	spec.CgroupNS = true
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var got childSpec
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&got, spec) {
		t.Errorf("round trip:\n got %+v\nwant %+v", got, *spec)
	}
}
