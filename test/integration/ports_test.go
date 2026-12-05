//go:build integration && linux

package integration

// Phase 4 published ports (-p) and NAT: DNAT from the host (127.0.0.1 and a
// non-loopback address) and from another container (hairpin), two -p in
// one run, a host port already allocated, the PORTS column of ps, and the
// removal of the nftables rules by rm -f. Internet access through the
// masquerade only with GOCKER_IT_HUB=1.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
)

// ptTable is the nftables table of internal/firewall (family ip).
const ptTable = "gocker"

// ptGateway is the bridge address (paths.Gateway).
const ptGateway = "10.88.0.1"

// ptGet does one HTTP GET, without proxy or keep-alive, and returns the
// trimmed body.
func ptGet(url string) (string, error) {
	c := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return strings.TrimSpace(string(body)), nil
}

// ptWaitGet polls url until it answers want (the server may still be
// starting).
func ptWaitGet(t *testing.T, url, want string) {
	t.Helper()
	var got string
	var err error
	if !lcWaitFor(15*time.Second, func() bool {
		got, err = ptGet(url)
		return err == nil && got == want
	}) {
		t.Errorf("GET %s: want %q, got %q (%v)", url, want, got, err)
	}
}

// ptHostIPv4 returns an IPv4 address of a host interface that is up, not
// loopback and not the bridge or a veth; "" if there is none.
func ptHostIPv4(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 ||
			ifc.Name == "gocker0" || strings.HasPrefix(ifc.Name, "veth") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				return n.IP.String()
			}
		}
	}
	return ""
}

// ptTag decodes a rule's user data: an nft comment (TLV type 0,
// NUL-terminated), else the raw bytes.
func ptTag(ud []byte) string {
	if len(ud) >= 2 && ud[0] == 0 && 2+int(ud[1]) <= len(ud) {
		return strings.TrimSuffix(string(ud[2:2+int(ud[1])]), "\x00")
	}
	return string(ud)
}

// ptRules returns "<chain> <tag>" for every rule of the gocker table,
// sorted.
func ptRules(t *testing.T) []string {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyIPv4)
	if err != nil {
		t.Fatalf("list nftables chains: %v", err)
	}
	var out []string
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != ptTable {
			continue
		}
		rules, err := c.GetRules(ch.Table, ch)
		if err != nil {
			t.Fatalf("list rules of %s/%s: %v", ptTable, ch.Name, err)
		}
		for _, r := range rules {
			out = append(out, ch.Name+" "+ptTag(r.UserData))
		}
	}
	slices.Sort(out)
	return out
}

// ptRulesOf returns the rules (see ptRules) tagged for container id.
func ptRulesOf(t *testing.T, id string) []string {
	t.Helper()
	var out []string
	for _, r := range ptRules(t) {
		if strings.Contains(r, " gocker:"+id+":") {
			out = append(out, r)
		}
	}
	return out
}

// ptRequireFree fails the test if a rule (left by an earlier run) already
// publishes one of the tcp host ports.
func ptRequireFree(t *testing.T, ports ...int) {
	t.Helper()
	for _, r := range ptRules(t) {
		for _, p := range ports {
			if strings.HasSuffix(r, fmt.Sprintf(":tcp:%d", p)) {
				t.Fatalf("host port %d is already published by a stale rule %q: remove it first", p, r)
			}
		}
	}
}

// ptWantRules checks that container id owns exactly one DNAT rule per
// host port in prerouting and in output.
func ptWantRules(t *testing.T, id string, hostPorts ...int) {
	t.Helper()
	var want []string
	for _, p := range hostPorts {
		for _, ch := range []string{"output", "prerouting"} {
			want = append(want, fmt.Sprintf("%s gocker:%s:tcp:%d", ch, id, p))
		}
	}
	slices.Sort(want)
	if got := ptRulesOf(t, id); !slices.Equal(got, want) {
		t.Errorf("rules of %s:\n got %q\nwant %q", id[:12], got, want)
	}
}

// ptPsLine returns the line of `gocker ps` showing container id.
func ptPsLine(e *env, id string) string {
	e.t.Helper()
	r := e.mustRun("ps")
	l := lcPsLine(r.stdout, id)
	if l == "" {
		e.t.Errorf("ps does not list %s\n%s", id[:12], r)
	}
	return l
}

// ptRemove runs rm -f id and checks that its rules are gone and that the
// host port no longer answers.
func ptRemove(e *env, id string, hostPorts ...int) {
	e.t.Helper()
	e.mustRun("rm", "-f", id)
	if got := ptRulesOf(e.t, id); len(got) != 0 {
		e.t.Errorf("rules of %s left after rm -f: %q", id[:12], got)
	}
	for _, p := range hostPorts {
		url := fmt.Sprintf("http://127.0.0.1:%d/", p)
		if body, err := ptGet(url); err == nil {
			e.t.Errorf("GET %s still answers %q after rm -f", url, body)
		}
	}
}

func TestPortsPublish(t *testing.T) {
	ptRequireFree(t, 18080)
	e := lcNewEnv(t)
	id := lcRunDetached(e, []string{"-p", "18080:8000"}, "listen", "8000", "hi")

	ptWaitGet(t, "http://127.0.0.1:18080/", "hi")
	ptWantRules(t, id, 18080)
	if l := ptPsLine(e, id); !strings.Contains(l, "0.0.0.0:18080->8000/tcp") {
		t.Errorf("ps: no PORTS 0.0.0.0:18080->8000/tcp in %q", l)
	}

	// Through a non-loopback address of the host.
	hostIP := ptHostIPv4(t)
	if hostIP == "" {
		t.Log("no non-loopback IPv4 address on the host: GET through it skipped")
	} else {
		ptWaitGet(t, "http://"+hostIP+":18080/", "hi")
	}

	// From another container, through a host address and through the
	// gateway (hairpin: DNAT back onto the bridge).
	for _, target := range []string{hostIP, ptGateway} {
		if target == "" {
			continue
		}
		r := e.runProbe(nil, "get", "http://"+target+":18080/")
		if got := strings.TrimSpace(r.stdout); r.code != 0 || got != "hi" {
			t.Errorf("from another container, GET %s:18080: want \"hi\"\n%s", target, r)
		}
	}

	ptRemove(e, id, 18080)
}

func TestPortsTwoMappings(t *testing.T) {
	ptRequireFree(t, 18081, 18082)
	e := lcNewEnv(t)
	id := lcRunDetached(e, []string{"-p", "18081:8000", "-p", "18082:8000"}, "listen", "8000", "two")

	ptWaitGet(t, "http://127.0.0.1:18081/", "two")
	ptWaitGet(t, "http://127.0.0.1:18082/", "two")
	ptWantRules(t, id, 18081, 18082)
	if l, want := ptPsLine(e, id), "0.0.0.0:18081->8000/tcp, 0.0.0.0:18082->8000/tcp"; !strings.Contains(l, want) {
		t.Errorf("ps: no PORTS %q in %q", want, l)
	}

	ptRemove(e, id, 18081, 18082)
}

func TestPortsAlreadyAllocated(t *testing.T) {
	ptRequireFree(t, 18080)
	e := lcNewEnv(t)
	id := lcRunDetached(e, []string{"-p", "18080:8000"}, "listen", "8000", "first")
	ptWaitGet(t, "http://127.0.0.1:18080/", "first")
	before := ptRules(t)

	r := e.gocker("", "run", "-d", "-p", "18080:8001", "--rootfs", e.rootfs, "/probe", "listen", "8001", "second")
	if r.code == 0 {
		t.Errorf("second container publishing 18080: want a failure\n%s", r)
	}
	if !strings.Contains(r.stderr+r.stdout, "port is already allocated") {
		t.Errorf("second container publishing 18080: want \"port is already allocated\"\n%s", r)
	}
	if after := ptRules(t); !slices.Equal(after, before) {
		t.Errorf("the failed run changed the rules:\nbefore %q\nafter  %q", before, after)
	}
	ptWantRules(t, id, 18080)
	ptWaitGet(t, "http://127.0.0.1:18080/", "first")

	ptRemove(e, id, 18080)
}

func TestPortsNeedBridgeNetwork(t *testing.T) {
	ptRequireFree(t, 18083)
	e := lcNewEnv(t)
	for _, mode := range []string{"none", "host"} {
		r := e.runProbe([]string{"-p", "18083:80", "--network", mode}, "exit", "0")
		if r.code != 125 {
			t.Errorf("-p with --network %s: want exit 125\n%s", mode, r)
		}
	}
	ptRequireFree(t, 18083)
}

// ptGocker is env.gocker with a longer timeout (image pulls).
func ptGocker(e *env, timeout time.Duration, args ...string) result {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gockerBin, args...)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root, hostOnlyVar+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	r := result{args: args, stdout: stdout.String(), stderr: stderr.String()}
	if ctx.Err() != nil {
		e.t.Fatalf("timed out after %v\n%s", timeout, r)
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		r.code = exitErr.ExitCode()
	default:
		e.t.Fatalf("gocker %s: %v", strings.Join(args, " "), err)
	}
	e.t.Logf("%s", r)
	return r
}

// TestPortsInternet reaches the Internet from a container through the
// masquerade (DNS included). It needs Internet access: set GOCKER_IT_HUB=1.
func TestPortsInternet(t *testing.T) {
	if os.Getenv("GOCKER_IT_HUB") != "1" {
		t.Skip("Internet test: set GOCKER_IT_HUB=1 (needs Internet access)")
	}
	e := lcNewEnv(t)
	if r := ptGocker(e, 10*time.Minute, "run", "alpine:3.20", "wget", "-q", "-O-", "http://example.com"); r.code != 0 {
		t.Errorf("wget http://example.com from a container: want exit 0\n%s", r)
	}
	if r := ptGocker(e, 5*time.Minute, "run", "alpine:3.20", "apk", "add", "--no-cache", "curl"); r.code != 0 {
		t.Errorf("apk add curl in a container: want exit 0\n%s", r)
	}
}
