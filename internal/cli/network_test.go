package cli

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hamoudiayoub/gocker/internal/firewall"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestParsePublish(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want []types.PortMapping
	}{
		{[]string{"-p", "8080:80"}, []types.PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}},
		{[]string{"--network", "bridge", "--publish", "5353:53/udp"}, []types.PortMapping{{HostPort: 5353, ContainerPort: 53, Protocol: "udp"}}},
		{[]string{"--network", "", "-p", "1:65535/tcp"}, []types.PortMapping{{HostPort: 1, ContainerPort: 65535, Protocol: "tcp"}}},
		// Repeatable, in order; one host port may serve tcp and udp.
		{[]string{"-p", "8080:80", "-p", "53:53/udp", "-p", "53:53/tcp", "-p", "8443:443"}, []types.PortMapping{
			{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
			{HostPort: 53, ContainerPort: 53, Protocol: "udp"},
			{HostPort: 53, ContainerPort: 53, Protocol: "tcp"},
			{HostPort: 8443, ContainerPort: 443, Protocol: "tcp"},
		}},
		// Two host ports may forward to the same container port.
		{[]string{"-p", "8080:80", "-p", "8081:80"}, []types.PortMapping{
			{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
			{HostPort: 8081, ContainerPort: 80, Protocol: "tcp"},
		}},
	} {
		argv := append(append([]string{"--rootfs", "/r"}, tc.argv...), "sh")
		o, err := parseRunArgs(argv)
		if err != nil {
			t.Errorf("parseRunArgs(%q): %v", argv, err)
			continue
		}
		if o.network != types.NetworkBridge || !reflect.DeepEqual(o.ports, tc.want) {
			t.Errorf("parseRunArgs(%q): network %q, ports %+v; want bridge, %+v", argv, o.network, o.ports, tc.want)
		}
		cfg, err := o.buildConfig(time.Now(), func(string) (string, bool) { return "", false }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.NetworkMode != types.NetworkBridge || !reflect.DeepEqual(cfg.Ports, tc.want) {
			t.Errorf("config of %q: network %q, ports %+v", argv, cfg.NetworkMode, cfg.Ports)
		}
	}

	for _, mode := range []string{types.NetworkNone, types.NetworkHost} {
		o, err := parseRunArgs([]string{"--rootfs", "/r", "--network", mode, "sh"})
		if err != nil || o.network != mode || o.ports != nil {
			t.Errorf("--network %s: %+v, %v", mode, o, err)
		}
	}

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"--network", "none", "-p", "1:1"}, "-p/--publish needs the bridge network: ports cannot be published with --network none"},
		{[]string{"-p", "8080:80", "--network", "host"}, "ports cannot be published with --network host"},
		{[]string{"-p", "8080:80", "-p", "8080:81"}, "-p/--publish: host port 8080/tcp is published twice"},
		{[]string{"-p", "8080:80/tcp", "-p", "8080:80"}, "host port 8080/tcp is published twice"},
		{[]string{"-p", "53:53/udp", "-p", "53:54/udp"}, "host port 53/udp is published twice"},
		{[]string{"-p", "80"}, "-p/--publish: "},
		{[]string{"-p", "abc:80"}, "-p/--publish: "},
		{[]string{"-p", "0:80"}, "-p/--publish: "},
		{[]string{"-p", "8080:65536"}, "-p/--publish: "},
		{[]string{"-p", "8080:80/sctp"}, "-p/--publish: "},
		{[]string{"-p", ""}, "-p/--publish: "},
		{[]string{"-p"}, "flag needs an argument"},
	} {
		argv := append(append([]string{"--rootfs", "/r"}, tc.argv...), "sh")
		if tc.argv[len(tc.argv)-1] == "-p" {
			argv = append([]string{"--rootfs", "/r"}, tc.argv...)
		}
		if _, err := parseRunArgs(argv); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseRunArgs(%q) error = %v, want it to contain %q", argv, err, tc.want)
		}
	}
}

func TestRunPublish(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	code, stdout, stderr := runCLI("run", "-d", "-p", "8080:80", "--publish", "5353:53/udp", "--rootfs", t.TempDir(), "sleep", "100")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	cfg := onlyContainer(t, store).Config
	want := []types.PortMapping{
		{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
		{HostPort: 5353, ContainerPort: 53, Protocol: "udp"},
	}
	if cfg.NetworkMode != types.NetworkBridge || !reflect.DeepEqual(cfg.Ports, want) {
		t.Errorf("config: network %q, ports %+v; want bridge, %+v", cfg.NetworkMode, cfg.Ports, want)
	}
	if !reflect.DeepEqual(f.spawned, []string{cfg.ID}) {
		t.Errorf("spawned %q", f.spawned)
	}

	// Usage errors: 125, nothing created or started.
	for _, args := range [][]string{
		{"run", "--network", "none", "-p", "1:1", "--rootfs", t.TempDir(), "x"},
		{"run", "--network", "host", "-p", "8080:80", "--rootfs", t.TempDir(), "x"},
		{"run", "-p", "8080:80", "-p", "8080:90", "--rootfs", t.TempDir(), "x"},
		{"run", "-p", "nope", "--rootfs", t.TempDir(), "x"},
	} {
		code, stdout, stderr := runCLI(args...)
		if code != 125 || stdout != "" || !strings.Contains(stderr, "-p/--publish") ||
			!strings.Contains(stderr, "See 'gocker run --help'.") {
			t.Errorf("%q: code %d, stdout %q, stderr %q; want a 125 usage error about -p", args, code, stdout, stderr)
		}
	}
	if list, _ := store.List(); len(list) != 1 || len(f.spawned) != 1 || len(f.runOpts) != 0 {
		t.Errorf("invalid runs created %d containers (want 1), spawned %d, ran %d", len(list), len(f.spawned), len(f.runOpts))
	}
}

func TestPsPorts(t *testing.T) {
	store := setRoot(t)
	installFakeShim(t)
	now := time.Now().UTC().Truncate(time.Second)
	ports := []types.PortMapping{
		{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
		{HostPort: 5353, ContainerPort: 53, Protocol: "udp"},
	}
	add := func(prefix, name string, created time.Time, ports []types.PortMapping, mutate func(*types.ContainerState)) {
		t.Helper()
		id := fullID(prefix)
		cfg := &types.ContainerConfig{
			ID: id, Name: name, RootfsDir: "/tmp/alpine", Args: []string{"/probe", "listen", "80"},
			Hostname: id[:12], NetworkMode: types.NetworkBridge, Ports: ports, CreatedAt: created,
		}
		if _, err := store.Create(cfg); err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			if _, err := store.UpdateState(id, func(st *types.ContainerState) error { mutate(st); return nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("aaaa", "published", now.Add(-3*time.Minute), ports, running)
	add("bbbb", "unpublished", now.Add(-2*time.Minute), nil, running)
	add("cccc", "exited", now.Add(-time.Minute), ports, stoppedWith(0))
	add("dddd", "created", now, ports, nil)

	var out, errb bytes.Buffer
	if err := listContainers(store, &out, &errb, true, false, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("ps -a:\n%s", out.String())
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("ps -a printed %d lines", len(lines))
	}
	header := lines[0]
	if strings.Join(strings.Fields(header), " ") != "CONTAINER ID IMAGE COMMAND CREATED STATUS PORTS NAMES" {
		t.Errorf("header = %q", header)
	}
	portsCol := utf8.RuneCountInString(header[:strings.Index(header, "PORTS")])
	namesCol := utf8.RuneCountInString(header[:strings.Index(header, "NAMES")])

	wantPorts := "0.0.0.0:8080->80/tcp, 0.0.0.0:5353->53/udp"
	if got := firewall.FormatPorts(ports); got != wantPorts {
		t.Errorf("firewall.FormatPorts = %q, want %q", got, wantPorts)
	}
	for i, w := range []struct{ name, ports string }{
		{"created", ""}, // not running: nothing published
		{"exited", ""},  // stopped: its ports were released
		{"unpublished", ""},
		{"published", wantPorts},
	} {
		row := []rune(lines[i+1])
		if len(row) < namesCol {
			t.Errorf("row %d too short: %q", i, string(row))
			continue
		}
		if got := strings.TrimSpace(string(row[portsCol:namesCol])); got != w.ports {
			t.Errorf("row %d (%s) PORTS = %q, want %q", i, w.name, got, w.ports)
		}
		if got := string(row[namesCol:]); got != w.name {
			t.Errorf("row %d NAMES = %q, want %q", i, got, w.name)
		}
	}
}
