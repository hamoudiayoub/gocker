//go:build integration && linux

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Phase 4 bridge networking: eth0 and the default route, traffic between
// containers and from a container to the host, the /etc files, and the
// cleanup of veths and IPs (rm -f, --rm, a shim killed with SIGKILL).
//
// The bridge is host-wide but every test has its own GOCKER_ROOT, hence its
// own ipam.json: these tests must not run in parallel with other users of
// gocker0 on the same host.

const (
	// nwBridge and nwGateway are paths.BridgeName and paths.Gateway.
	nwBridge  = "gocker0"
	nwGateway = "10.88.0.1"
	nwWait    = 10 * time.Second
)

var (
	nwFullIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nwIPRe     = regexp.MustCompile(`^10\.88\.\d{1,3}\.\d{1,3}$`)
	// nwEth0Re matches the eth0 line of `probe ip`.
	nwEth0Re = regexp.MustCompile(`(?m)^eth0 (10\.88\.\d{1,3}\.\d{1,3})/16$`)
)

// nwState is the part of state.json these tests read.
type nwState struct {
	Status        string `json:"status"`
	Pid           int    `json:"pid"`
	PidStartTime  uint64 `json:"pidStartTime"`
	ShimPid       int    `json:"shimPid"`
	ShimStartTime uint64 `json:"shimStartTime"`
	IP            string `json:"ip"`
}

// nwNewEnv is newEnv plus, when the test ends, rm -f of every container
// left, then a check that no veth appeared on the host and that ipam.json
// holds no address.
func nwNewEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	before := nwVeths(t)
	// Cleanups run last-registered first: the rm -f below runs before this.
	t.Cleanup(func() {
		if leaked := nwWaitNoNewVeth(t, before); len(leaked) > 0 {
			t.Errorf("veth left on the host: %q", leaked)
		}
		if alloc := nwIPAM(t, e); len(alloc) > 0 {
			t.Errorf("addresses left in ipam.json: %v", alloc)
		}
	})
	t.Cleanup(func() {
		r := e.gocker("", "ps", "-a", "-q")
		if ids := lines(r.stdout); len(ids) > 0 {
			if r := e.gocker("", append([]string{"rm", "-f"}, ids...)...); r.code != 0 {
				t.Errorf("cleanup: rm -f failed\n%s", r)
			}
		}
	})
	return e
}

// nwDetach runs `gocker run -d --rootfs <rootfs> <flags...> /probe
// <probeArgs...>` and returns the full container ID it prints.
func nwDetach(e *env, flags []string, probeArgs ...string) string {
	e.t.Helper()
	r := e.runProbe(append([]string{"-d"}, flags...), probeArgs...)
	id := strings.TrimSpace(r.stdout)
	if r.code != 0 || !nwFullIDRe.MatchString(id) {
		e.t.Fatalf("run -d: want exit 0 and the full container ID\n%s", r)
	}
	return id
}

// nwReadState reads <GOCKER_ROOT>/containers/<id>/state.json.
func nwReadState(e *env, id string) (*nwState, error) {
	data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "state.json"))
	if err != nil {
		return nil, err
	}
	var st nwState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state.json of %s: %w", id, err)
	}
	return &st, nil
}

// nwWaitStatus polls state.json until the container has status want.
func nwWaitStatus(e *env, id, want string) *nwState {
	e.t.Helper()
	deadline := time.Now().Add(nwWait)
	for {
		st, err := nwReadState(e, id)
		if err == nil && st.Status == want {
			return st
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s not %s after %v: %+v, %v", id[:12], want, nwWait, st, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// nwWaitLog polls `gocker logs <id>` until its stdout contains want, and
// returns that stdout.
func nwWaitLog(e *env, id, want string) string {
	e.t.Helper()
	deadline := time.Now().Add(nwWait)
	for {
		r := e.gocker("", "logs", id)
		if r.code == 0 && strings.Contains(r.stdout, want) {
			return r.stdout
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s: %q not in the logs after %v\n%s", id[:12], want, nwWait, r)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// nwIPAM returns the allocations of <GOCKER_ROOT>/network/ipam.json
// (container ID → address), empty if the file does not exist.
func nwIPAM(t *testing.T, e *env) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.root, "network", "ipam.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Allocations map[string]string `json:"allocations"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("ipam.json: %v\n%s", err, data)
	}
	return st.Allocations
}

// nwVethName is the host side of container id's veth pair.
func nwVethName(id string) string { return "veth" + id[:7] }

// nwLinkExists reports whether the host has a network interface called name.
func nwLinkExists(t *testing.T, name string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join("/sys/class/net", name))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

// nwVeths returns the host interfaces whose name starts with "veth".
func nwVeths(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), "veth") {
			out = append(out, de.Name())
		}
	}
	return out
}

// nwWaitNoNewVeth waits (5 s at most: the kernel destroys a dead network
// namespace asynchronously) until no veth outside before exists, and returns
// those still there.
func nwWaitNoNewVeth(t *testing.T, before []string) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var added []string
		for _, v := range nwVeths(t) {
			if !slices.Contains(before, v) {
				added = append(added, v)
			}
		}
		if len(added) == 0 || time.Now().After(deadline) {
			return added
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// nwWaitLinkGone waits (5 s at most) until the host has no interface name.
func nwWaitLinkGone(t *testing.T, name string) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for nwLinkExists(t, name) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// nwProcAlive reports whether pid runs with the given start time (field 22
// of /proc/<pid>/stat), zombies counting as dead.
func nwProcAlive(pid int, startTime uint64) bool {
	if pid <= 0 {
		return false
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" {
		return false
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	return err == nil && (startTime == 0 || start == startTime)
}

// nwCheckAttached checks the host side of a running container: veth on the
// bridge with hairpin mode, and its address in ipam.json and state.json.
func nwCheckAttached(e *env, id string) *nwState {
	e.t.Helper()
	st := nwWaitStatus(e, id, "running")
	if !nwIPRe.MatchString(st.IP) {
		e.t.Fatalf("state.json of a running bridge container: ip = %q, want 10.88.x.y", st.IP)
	}
	veth := nwVethName(id)
	if !nwLinkExists(e.t, veth) {
		e.t.Fatalf("no %s on the host for running container %s", veth, id[:12])
	}
	master, err := os.Readlink(filepath.Join("/sys/class/net", veth, "master"))
	if err != nil || filepath.Base(master) != nwBridge {
		e.t.Errorf("%s: master = %q (%v), want %s", veth, master, err, nwBridge)
	}
	if hp, err := os.ReadFile(filepath.Join("/sys/class/net", veth, "brport", "hairpin_mode")); err != nil || strings.TrimSpace(string(hp)) != "1" {
		e.t.Errorf("%s: hairpin_mode = %q (%v), want 1", veth, hp, err)
	}
	if alloc := nwIPAM(e.t, e); alloc[id] != st.IP {
		e.t.Errorf("ipam.json: %s = %q, want %q (state.json)", id[:12], alloc[id], st.IP)
	}
	return st
}

// nwCheckDetached checks that container id left no veth and no address.
func nwCheckDetached(e *env, id string) {
	e.t.Helper()
	if !nwWaitLinkGone(e.t, nwVethName(id)) {
		e.t.Errorf("%s still exists after the container was removed", nwVethName(id))
	}
	if ip, ok := nwIPAM(e.t, e)[id]; ok {
		e.t.Errorf("ipam.json still holds %s for %s", ip, id[:12])
	}
}

func TestNetworkBridgeIsDefault(t *testing.T) {
	e := nwNewEnv(t)
	for _, flags := range [][]string{{"--rm"}, {"--rm", "--network", "bridge"}} {
		r := e.runProbe(flags, "ip")
		if r.code != 0 {
			t.Fatalf("want exit 0\n%s", r)
		}
		got := lines(r.stdout)
		if !nwEth0Re.MatchString(r.stdout) {
			t.Errorf("flags %q: no \"eth0 10.88.x.y/16\" line\n%s", flags, r)
		}
		for _, want := range []string{"lo 127.0.0.1/8", "default via " + nwGateway} {
			if !slices.Contains(got, want) {
				t.Errorf("flags %q: no %q line\n%s", flags, want, r)
			}
		}
	}

	if !nwLinkExists(t, nwBridge) {
		t.Fatalf("no %s on the host", nwBridge)
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", nwBridge, "bridge")); err != nil {
		t.Errorf("%s is not a bridge: %v", nwBridge, err)
	}
	if fwd, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err != nil || strings.TrimSpace(string(fwd)) != "1" {
		t.Errorf("ip_forward = %q (%v), want 1", fwd, err)
	}
	addrs, err := nwIfaceAddrs(nwBridge)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(addrs, nwGateway+"/16") {
		t.Errorf("%s addresses = %q, want %s/16", nwBridge, addrs, nwGateway)
	}
}

// nwIfaceAddrs returns the IPv4 addresses of a host interface.
func nwIfaceAddrs(name string) ([]string, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, n.String())
		}
	}
	return out, nil
}

func TestNetworkContainerToContainer(t *testing.T) {
	e := nwNewEnv(t)
	a := nwDetach(e, nil, "listen", "8000")
	nwWaitLog(e, a, "listening")
	st := nwCheckAttached(e, a)

	// A's default hostname is its short ID.
	r := e.runProbe([]string{"--rm"}, "get", "http://"+st.IP+":8000/")
	if want := "hello from " + a[:12] + "\n"; r.code != 0 || r.stdout != want {
		t.Errorf("GET from another container: want %q\n%s", want, r)
	}
	e.mustRun("rm", "-f", a)
	nwCheckDetached(e, a)
}

func TestNetworkContainerToHost(t *testing.T) {
	e := nwNewEnv(t)
	// The first bridge container creates the bridge, whose address the
	// host listener needs.
	if r := e.runProbe([]string{"--rm"}, "exit", "0"); r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	ln, err := net.Listen("tcp4", nwGateway+":0")
	if err != nil {
		t.Fatalf("listen on the bridge address: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "hello from the host")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	url := fmt.Sprintf("http://%s:%d/", nwGateway, ln.Addr().(*net.TCPAddr).Port)
	if r := e.runProbe([]string{"--rm"}, "get", url); r.code != 0 || r.stdout != "hello from the host\n" {
		t.Errorf("GET %s from a container: want the host's answer\n%s", url, r)
	}
}

func TestNetworkRmForceCleansUp(t *testing.T) {
	e := nwNewEnv(t)
	id := nwDetach(e, nil, "sleep", "300")
	nwCheckAttached(e, id)
	e.mustRun("rm", "-f", id)
	nwCheckDetached(e, id)
	e.checkContainersDirEmpty()
}

func TestNetworkRunRmLeavesNothing(t *testing.T) {
	e := nwNewEnv(t)
	before := nwVeths(t)
	var ips []string
	for i := range 30 {
		r := e.runProbe([]string{"--rm"}, "ip")
		m := nwEth0Re.FindStringSubmatch(r.stdout)
		if r.code != 0 || m == nil {
			t.Fatalf("run %d: want exit 0 and an eth0 address\n%s", i, r)
		}
		ips = append(ips, m[1])
	}
	if leaked := nwWaitNoNewVeth(t, before); len(leaked) > 0 {
		t.Errorf("veth left after 30 run --rm: %q", leaked)
	}
	if alloc := nwIPAM(t, e); len(alloc) > 0 {
		t.Errorf("addresses left after 30 run --rm: %v", alloc)
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after run --rm: %q", ids)
	}
	// Next-fit allocation: a released address is not handed out again at once.
	slices.Sort(ips)
	if c := slices.Compact(slices.Clone(ips)); len(c) != len(ips) {
		t.Errorf("addresses reused across 30 sequential containers: %q", ips)
	}
}

func TestNetworkShimKilled(t *testing.T) {
	e := nwNewEnv(t)
	id := nwDetach(e, nil, "sleep", "300")
	st := nwCheckAttached(e, id)
	if st.ShimPid <= 0 {
		t.Fatalf("state.json: no shim PID: %+v", st)
	}
	if err := syscall.Kill(st.ShimPid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill -9 shim %d: %v", st.ShimPid, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for nwProcAlive(st.ShimPid, st.ShimStartTime) {
		if time.Now().After(deadline) {
			t.Fatalf("shim %d survived SIGKILL", st.ShimPid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.mustRun("rm", "-f", id)
	nwCheckDetached(e, id)
	e.checkContainersDirEmpty()
}

func TestNetworkEtcFiles(t *testing.T) {
	e := nwNewEnv(t)
	const host = "nwbox"
	flags := []string{"--rm", "--hostname", host}

	if r := e.runProbe(flags, "cat", "/etc/hostname"); r.code != 0 || r.stdout != host+"\n" {
		t.Errorf("/etc/hostname: want %q\n%s", host+"\n", r)
	}

	r := e.runProbe(flags, "cat", "/etc/hosts")
	hostsLines := lines(r.stdout)
	if r.code != 0 || !slices.Contains(hostsLines, "127.0.0.1\tlocalhost") {
		t.Errorf("/etc/hosts: want a \"127.0.0.1\\tlocalhost\" line\n%s", r)
	}
	selfRe := regexp.MustCompile(`^10\.88\.\d{1,3}\.\d{1,3}\t` + host + `$`)
	if n := len(slices.DeleteFunc(slices.Clone(hostsLines), func(l string) bool { return !selfRe.MatchString(l) })); n != 1 {
		t.Errorf("/etc/hosts: want one \"<ip>\\t%s\" line, got %d\n%s", host, n, r)
	}

	r = e.runProbe(flags, "cat", "/etc/resolv.conf")
	var nameservers []string
	for _, l := range lines(r.stdout) {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
			nameservers = append(nameservers, f[1])
			if a, err := netip.ParseAddr(f[1]); err != nil || a.Unmap().IsLoopback() {
				t.Errorf("/etc/resolv.conf: nameserver %s does not answer from a container", f[1])
			}
		}
	}
	if r.code != 0 || len(nameservers) == 0 {
		t.Errorf("/etc/resolv.conf: want at least one nameserver\n%s", r)
	}

	if r := e.runProbe(flags, "resolve", host); r.code != 0 || !nwIPRe.MatchString(strings.TrimSpace(r.stdout)) {
		t.Errorf("resolve %s: want one 10.88.x.y address\n%s", host, r)
	}

	// The name resolves to the container's own address: the hosts file of a
	// container (written into its directory and bind-mounted on its
	// /etc/hosts) maps its hostname to the address in state.json.
	id := nwDetach(e, []string{"--hostname", "nwweb"}, "listen", "8000")
	nwWaitLog(e, id, "listening")
	st := nwCheckAttached(e, id)
	if data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "hosts")); err != nil || !strings.Contains(string(data), st.IP+"\tnwweb\n") {
		t.Errorf("hosts of %s: want %q (%v)\n%s", id[:12], st.IP+"\tnwweb", err, data)
	}
	// And the container's resolver returns it.
	res := nwDetach(e, []string{"--hostname", "nwres"}, "resolve", "nwres")
	nwWaitStatus(e, res, "stopped")
	got := strings.TrimSpace(nwWaitLog(e, res, "10.88."))
	data, err := os.ReadFile(filepath.Join(e.root, "containers", res, "hosts"))
	if err != nil || !nwIPRe.MatchString(got) || !strings.Contains(string(data), got+"\tnwres\n") {
		t.Errorf("resolve nwres = %q, hosts file of the container (%v):\n%s", got, err, data)
	}
}

func TestNetworkNoneHasOnlyLoopback(t *testing.T) {
	e := nwNewEnv(t)
	flags := []string{"--rm", "--network", "none", "--hostname", "nwnone"}
	r := e.runProbe(flags, "ip")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	for _, l := range lines(r.stdout) {
		if l != "lo 127.0.0.1/8" {
			t.Errorf("--network none: unexpected %q (want lo only, no default route)\n%s", l, r)
		}
	}
	if r := e.runProbe(flags, "ls", "/sys/class/net"); r.code != 0 || !slices.Equal(lines(r.stdout), []string{"lo"}) {
		t.Errorf("--network none: want only lo in /sys/class/net\n%s", r)
	}
	r = e.runProbe(flags, "cat", "/etc/hosts")
	if r.code != 0 || !slices.Contains(lines(r.stdout), "127.0.0.1\tlocalhost") || strings.Contains(r.stdout, "10.88.") {
		t.Errorf("--network none: /etc/hosts wants the loopback entries only\n%s", r)
	}
	if r := e.runProbe(flags, "cat", "/etc/hostname"); r.code != 0 || r.stdout != "nwnone\n" {
		t.Errorf("--network none: /etc/hostname\n%s", r)
	}
	if alloc := nwIPAM(t, e); len(alloc) > 0 {
		t.Errorf("--network none allocated addresses: %v", alloc)
	}
}

func TestNetworkHostCopiesHostFiles(t *testing.T) {
	e := nwNewEnv(t)
	for _, f := range []string{"/etc/resolv.conf", "/etc/hosts"} {
		want, err := os.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		r := e.runProbe([]string{"--rm", "--network", "host"}, "cat", f)
		if r.code != 0 || r.stdout != string(want) {
			t.Errorf("--network host: %s differs from the host's %q\n%s", f, want, r)
		}
	}
	if alloc := nwIPAM(t, e); len(alloc) > 0 {
		t.Errorf("--network host allocated addresses: %v", alloc)
	}
}
