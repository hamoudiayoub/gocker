//go:build integration && linux

package integration

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Phase 4 CLI: the bridge network is the default, ps shows the published
// ports, inspect the container IP, -p needs the bridge, and every container
// gets its own /etc/hosts, /etc/hostname and /etc/resolv.conf (bind mounts
// of files in its state directory: writes stay in the container).

// ncWait bounds every wait for a container to change.
const ncWait = 20 * time.Second

// ncSubnet and ncGateway are the bridge network (paths.Subnet, paths.Gateway).
var (
	ncSubnet  = netip.MustParsePrefix("10.88.0.0/16")
	ncGateway = netip.MustParseAddr("10.88.0.1")
	ncIDRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ncInspected is the part of one `gocker inspect` element read here.
type ncInspected struct {
	Config struct {
		ID          string `json:"id"`
		Hostname    string `json:"hostname"`
		NetworkMode string `json:"networkMode"`
		Ports       []struct {
			HostPort      int    `json:"hostPort"`
			ContainerPort int    `json:"containerPort"`
			Protocol      string `json:"protocol"`
		} `json:"ports"`
	} `json:"Config"`
	State struct {
		Status string `json:"status"`
		IP     string `json:"ip"`
	} `json:"State"`
}

// ncInspect returns `gocker inspect ref`, which must succeed.
func ncInspect(e *env, ref string) ncInspected {
	e.t.Helper()
	r := e.mustRun("inspect", ref)
	var list []ncInspected
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil || len(list) != 1 {
		e.t.Fatalf("inspect %s: want a JSON array of one element (%v)\n%s", ref, err, r)
	}
	return list[0]
}

// ncDetach runs `gocker run -d --rootfs <rootfs> <flags...> /probe
// <probeArgs...>`, checks that it printed the full ID, and removes the
// container (rm -f) when the test ends.
func ncDetach(e *env, flags []string, probeArgs ...string) string {
	e.t.Helper()
	r := e.runProbe(append([]string{"-d"}, flags...), probeArgs...)
	id := strings.TrimSuffix(r.stdout, "\n")
	if r.code != 0 || !ncIDRe.MatchString(id) {
		e.t.Fatalf("run -d: want exit 0 and the full ID\n%s", r)
	}
	e.t.Cleanup(func() { e.gocker("", "rm", "-f", id) })
	return id
}

// ncWaitLog polls `gocker logs id` until its stdout contains want.
func ncWaitLog(e *env, id, want string) {
	e.t.Helper()
	deadline := time.Now().Add(ncWait)
	for {
		r := e.mustRun("logs", id)
		if strings.Contains(r.stdout, want) {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("logs %s: no %q after %v\n%s", id, want, ncWait, r)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ncAddrs parses the output of `probe ip`: interface → IPv4 prefix, and the
// default gateway (invalid if none).
func ncAddrs(t *testing.T, out string) (map[string]netip.Prefix, netip.Addr) {
	t.Helper()
	ifaces := map[string]netip.Prefix{}
	var gw netip.Addr
	for _, l := range lines(out) {
		if g, ok := strings.CutPrefix(l, "default via "); ok {
			a, err := netip.ParseAddr(g)
			if err != nil {
				t.Fatalf("probe ip: bad default route %q", l)
			}
			gw = a
			continue
		}
		f := strings.Fields(l)
		if len(f) != 2 {
			t.Fatalf("probe ip: malformed line %q", l)
		}
		p, err := netip.ParsePrefix(f[1])
		if err != nil {
			t.Fatalf("probe ip: bad address in %q: %v", l, err)
		}
		ifaces[f[0]] = p
	}
	return ifaces, gw
}

// ncContainerIP checks that s is a container address of the bridge network.
func ncContainerIP(t *testing.T, what, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !ncSubnet.Contains(a) || a == ncGateway || a == ncSubnet.Addr() {
		t.Fatalf("%s = %q: want a container address in %s", what, s, ncSubnet)
	}
	return a
}

// ncHostsIP returns the address of name in the hosts file content data.
func ncHostsIP(data, name string) string {
	for _, l := range strings.Split(data, "\n") {
		f := strings.Fields(l)
		for _, n := range f[min(1, len(f)):] {
			if n == name {
				return f[0]
			}
		}
	}
	return ""
}

// ncStateFile returns the content of a file of container id's state
// directory (paths.ContainerDir).
func ncStateFile(e *env, id, name string) string {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.root, "containers", id, name))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func TestNetCLIBridgeByDefault(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe([]string{"--name", "nc_default"}, "ip")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	ifaces, gw := ncAddrs(t, r.stdout)
	eth0, ok := ifaces["eth0"]
	if !ok || eth0.Bits() != ncSubnet.Bits() {
		t.Fatalf("probe ip: want eth0 with a /%d address\n%s", ncSubnet.Bits(), r)
	}
	ncContainerIP(t, "eth0 address", eth0.Addr().String())
	if lo := ifaces["lo"]; lo.String() != "127.0.0.1/8" {
		t.Errorf("probe ip: lo = %v, want 127.0.0.1/8\n%s", lo, r)
	}
	if gw != ncGateway {
		t.Errorf("probe ip: default route via %v, want %v\n%s", gw, ncGateway, r)
	}
	c := ncInspect(e, "nc_default")
	if c.Config.NetworkMode != "bridge" {
		t.Errorf("inspect: networkMode %q, want bridge", c.Config.NetworkMode)
	}
	// Stopped: the address went back to the pool.
	if c.State.Status != "stopped" || c.State.IP != "" {
		t.Errorf("inspect after the exit: status %q, ip %q; want stopped without IP", c.State.Status, c.State.IP)
	}
}

func TestNetCLIPsPortsAndInspectIP(t *testing.T) {
	e := newEnv(t)
	id := ncDetach(e, []string{"-p", "18090:8000", "--name", "nc_web", "--hostname", "ncweb"}, "listen", "8000")
	ncWaitLog(e, id, "listening")

	const want = "0.0.0.0:18090->8000/tcp"
	for _, args := range [][]string{{"ps"}, {"ps", "-a"}} {
		ps := e.mustRun(args...)
		ls := lines(ps.stdout)
		if len(ls) == 0 || strings.Join(strings.Fields(ls[0]), " ") != "CONTAINER ID IMAGE COMMAND CREATED STATUS PORTS NAMES" {
			t.Errorf("%q: want Docker's header with PORTS between STATUS and NAMES\n%s", args, ps)
		}
		row := ""
		for _, l := range ls[1:] {
			if strings.HasPrefix(l, id[:12]+" ") {
				row = l
			}
		}
		if !strings.Contains(row, want) || !strings.HasSuffix(row, " nc_web") ||
			strings.Index(row, want) < strings.Index(row, "Up ") {
			t.Errorf("%q: want the row of %s to show %q after its status, before its name\n%s", args, id[:12], want, ps)
		}
	}

	c := ncInspect(e, id)
	if c.State.Status != "running" || len(c.Config.Ports) != 1 || c.Config.Ports[0].HostPort != 18090 ||
		c.Config.Ports[0].ContainerPort != 8000 || c.Config.Ports[0].Protocol != "tcp" {
		t.Errorf("inspect: %+v, want running with the port mapping 18090:8000/tcp", c)
	}
	ip := ncContainerIP(t, "inspect State ip", c.State.IP)

	// The recorded IP is the container's eth0: its server answers there, and
	// its /etc/hosts maps its hostname to it.
	r := e.runProbe(nil, "get", "http://"+ip.String()+":8000/")
	if r.code != 0 || r.stdout != "hello from ncweb\n" {
		t.Errorf("GET the recorded IP from another container: want the server's greeting\n%s", r)
	}
	if got := ncHostsIP(ncStateFile(e, id, "hosts"), "ncweb"); got != ip.String() {
		t.Errorf("hosts file of the container maps ncweb to %q, want %s", got, ip)
	}
	// Another running container gets another address, which its own
	// `probe ip` prints.
	r = e.runProbe(nil, "ip")
	ifaces, _ := ncAddrs(t, r.stdout)
	if other := ifaces["eth0"].Addr(); r.code != 0 || other == ip {
		t.Errorf("second container: eth0 %v, want an address other than %v\n%s", other, ip, r)
	}

	// Once stopped, the ports are no longer shown and the IP is released.
	e.mustRun("stop", "-t", "1", id)
	ps := e.mustRun("ps", "-a")
	if strings.Contains(ps.stdout, "->") {
		t.Errorf("ps -a: a stopped container still shows published ports\n%s", ps)
	}
	if c := ncInspect(e, id); c.State.Status != "stopped" || c.State.IP != "" {
		t.Errorf("inspect after stop: status %q, ip %q; want stopped without IP", c.State.Status, c.State.IP)
	}
}

func TestNetCLIPublishUsageErrors(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{
		{"-p", "1:1", "--network", "none"},
		{"--network", "host", "-p", "18091:8000"},
		{"-p", "18091:8000", "-p", "18091:9000"},
		{"-p", "not-a-port"},
		{"--network", "nope"},
	} {
		r := e.runProbe(flags, "pid")
		if r.code != 125 || r.stdout != "" || !strings.Contains(r.stderr, "See 'gocker run --help'.") {
			t.Errorf("%q: want a usage error (exit 125)\n%s", flags, r)
		}
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("containers created by invalid runs: %q", ids)
	}
	// Without -p, none and host are fine.
	for _, mode := range []string{"none", "host"} {
		if r := e.runProbe([]string{"--network", mode}, "pid"); r.code != 0 {
			t.Errorf("--network %s: want exit 0\n%s", mode, r)
		}
	}
}

func TestNetCLIHostname(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe([]string{"--hostname", "box"}, "cat", "/etc/hostname")
	if r.code != 0 || r.stdout != "box\n" {
		t.Errorf("/etc/hostname: want \"box\\n\"\n%s", r)
	}
	r = e.runProbe([]string{"--hostname", "box"}, "resolve", "box")
	if r.code != 0 || len(lines(r.stdout)) != 1 {
		t.Fatalf("resolve box: want one address\n%s", r)
	}
	ncContainerIP(t, "resolve box", r.stdout)

	// The name resolves to the container's own address: compare with the
	// IP recorded for a running container and its hosts file.
	id := ncDetach(e, []string{"--hostname", "box"}, "listen", "8000")
	ncWaitLog(e, id, "listening")
	ip := ncInspect(e, id).State.IP
	if got := ncHostsIP(ncStateFile(e, id, "hosts"), "box"); got == "" || got != ip {
		t.Errorf("hosts file maps box to %q, want the container IP %q", got, ip)
	}
	if got := ncStateFile(e, id, "hostname"); got != "box\n" {
		t.Errorf("hostname file = %q, want \"box\\n\"", got)
	}

	// The default hostname (the short ID) is mapped too; localhost is loopback.
	r = e.runProbe([]string{"--name", "nc_short"}, "cat", "/etc/hosts")
	if r.code != 0 || ncHostsIP(r.stdout, "localhost") != "127.0.0.1" {
		t.Errorf("/etc/hosts: want localhost on 127.0.0.1\n%s", r)
	}
	c := ncInspect(e, "nc_short")
	if c.Config.Hostname != c.Config.ID[:12] {
		t.Errorf("default hostname %q, want the short ID %s", c.Config.Hostname, c.Config.ID[:12])
	}
	ncContainerIP(t, "/etc/hosts entry of the default hostname", ncHostsIP(r.stdout, c.Config.Hostname))
	// resolv.conf has a nameserver that answers from the container: no loopback.
	r = e.runProbe(nil, "cat", "/etc/resolv.conf")
	if r.code != 0 || !strings.Contains(r.stdout, "nameserver ") {
		t.Errorf("/etc/resolv.conf: want a nameserver\n%s", r)
	}
	for _, l := range lines(r.stdout) {
		if ns, ok := strings.CutPrefix(l, "nameserver "); ok {
			if a, err := netip.ParseAddr(strings.TrimSpace(ns)); err == nil && a.IsLoopback() {
				t.Errorf("/etc/resolv.conf: loopback nameserver %s does not answer from the container\n%s", a, r)
			}
		}
	}
}

func TestNetCLIImageContainerEtcFiles(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	ref := reg.push("nc/etc", "1", itImage{Layers: [][]itFile{probeLayer()}})
	e.mustRun("pull", ref)

	r := e.gocker("", "run", "--hostname", "imgbox", ref, "/probe", "cat", "/etc/hosts")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	ncContainerIP(t, "/etc/hosts entry of imgbox", ncHostsIP(r.stdout, "imgbox"))
	r = e.gocker("", "run", "--hostname", "imgbox", ref, "/probe", "cat", "/etc/hostname")
	if r.code != 0 || r.stdout != "imgbox\n" {
		t.Errorf("/etc/hostname: want \"imgbox\\n\"\n%s", r)
	}

	// The three files are mounts over the overlay root.
	r = e.gocker("", "run", ref, "/probe", "cat", "/proc/self/mountinfo")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	mounts := map[string]bool{}
	for _, l := range lines(r.stdout) {
		if f := strings.Fields(l); len(f) > 4 {
			mounts[f[4]] = true
		}
	}
	for _, p := range []string{"/", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"} {
		if !mounts[p] {
			t.Errorf("%s is not mounted in the image container\n%s", p, r)
		}
	}
}

func TestNetCLIEtcWritesStayPrivate(t *testing.T) {
	e := newEnv(t)
	hostHosts, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	// Should the host file change anyway, put it back for the other tests.
	t.Cleanup(func() {
		if now, err := os.ReadFile("/etc/hosts"); err == nil && !bytes.Equal(now, hostHosts) {
			os.WriteFile("/etc/hosts", hostHosts, 0o644)
		}
	})

	other := ncDetach(e, []string{"--hostname", "other"}, "sleep", "30")
	before := ncStateFile(e, other, "hosts")

	for _, mode := range []string{"bridge", "none", "host"} {
		name := "nc_writer_" + mode
		r := e.runProbe([]string{"--name", name, "--network", mode}, "write", "/etc/hosts", "x")
		if r.code != 0 {
			t.Fatalf("--network %s: write /etc/hosts: want exit 0\n%s", mode, r)
		}
		now, err := os.ReadFile("/etc/hosts")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(now, hostHosts) {
			t.Errorf("--network %s: writing the container's /etc/hosts changed the host's", mode)
		}
		if got := ncStateFile(e, other, "hosts"); got != before {
			t.Errorf("--network %s: another container's hosts file changed from %q to %q", mode, before, got)
		}
		// The write went to the writer's own copy.
		if got := ncStateFile(e, ncInspect(e, name).Config.ID, "hosts"); got != "x" {
			t.Errorf("--network %s: the writer's own hosts file = %q, want \"x\"", mode, got)
		}
	}

	// Nor the rootfs: its etc/ only holds the empty mount targets.
	for _, name := range []string{"hosts", "hostname", "resolv.conf"} {
		fi, err := os.Stat(filepath.Join(e.rootfs, "etc", name))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			t.Errorf("rootfs etc/%s: %v, %v; want an empty mount target", name, fi, err)
		}
	}
	// A new container starts from fresh files.
	r := e.runProbe([]string{"--hostname", "fresh"}, "cat", "/etc/hosts")
	if r.code != 0 || ncHostsIP(r.stdout, "fresh") == "" {
		t.Errorf("new container: want a fresh /etc/hosts mapping its hostname\n%s", r)
	}
}
