package shim

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/firewall"
	"github.com/hamoudiayoub/gocker/internal/network"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

var testPorts = []types.PortMapping{
	{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
	{HostPort: 5353, ContainerPort: 53, Protocol: "udp"},
}

// bridgeContainer makes a config use the bridge network with testPorts.
func bridgeContainer(c *types.ContainerConfig) {
	c.NetworkMode = types.NetworkBridge
	c.Hostname = "box"
	c.Ports = testPorts
}

func TestRunBridgeNetwork(t *testing.T) {
	h := newHarness(t)
	id := h.create(bridgeContainer)
	var atStart, atResume []string
	h.onStart = func(runtime.StartOptions) { atStart = h.netLog.list() }
	var atStarted *types.ContainerState
	h.proc.onResume = func(p *fakeProcess) { atResume = h.netLog.list() }
	code, err := Run(Options{ID: id, Started: func(err error) {
		atStarted = h.state(id)
		h.proc.finish(0)
	}})
	if code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}

	// Nothing before the child exists; everything before it may run.
	if len(atStart) != 0 {
		t.Errorf("network calls before the child was created: %q", atStart)
	}
	if want := []string{"net-setup", "fw-setup", "attach", "publish", "etc"}; !reflect.DeepEqual(atResume, want) {
		t.Errorf("network calls before Resume = %q, want %q", atResume, want)
	}
	if h.net.attachID != id || h.net.attachPid != h.proc.pid {
		t.Errorf("Attach(%s, %d), want Attach(%s, %d)", h.net.attachID, h.net.attachPid, id, h.proc.pid)
	}
	if h.fw.publishID != id || h.fw.publishIP != "10.88.0.2" || !reflect.DeepEqual(h.fw.publishPorts, testPorts) {
		t.Errorf("Publish(%s, %s, %v), want Publish(%s, 10.88.0.2, %v)", h.fw.publishID, h.fw.publishIP, h.fw.publishPorts, id, testPorts)
	}
	wantFiles := network.EtcFiles{Hostname: "box", NetworkMode: types.NetworkBridge, IP: "10.88.0.2"}
	if h.etc.dir != paths.ContainerDir(id) || h.etc.files != wantFiles {
		t.Errorf("WriteEtcFiles(%s, %+v), want (%s, %+v)", h.etc.dir, h.etc.files, paths.ContainerDir(id), wantFiles)
	}

	// The state says running with the IP when the start is reported.
	if atStarted == nil || atStarted.Status != types.StatusRunning || atStarted.IP != "10.88.0.2" {
		t.Errorf("state at Started = %+v, want running with IP 10.88.0.2", atStarted)
	}

	// Cleanup releases the ports and the network; the IP is forgotten.
	if got, want := h.netLog.list(), []string{"net-setup", "fw-setup", "attach", "publish", "etc", "unpublish", "detach"}; !reflect.DeepEqual(got, want) {
		t.Errorf("network calls = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(h.fw.unpublished, []string{id}) || !reflect.DeepEqual(h.net.detachedID, []string{id}) {
		t.Errorf("Unpublish %q, Detach %q; want %s for both", h.fw.unpublished, h.net.detachedID, id)
	}
	if st := h.state(id); st.Status != types.StatusStopped || st.IP != "" || st.Error != "" {
		t.Errorf("final state = %+v, want stopped without IP", st)
	}
}

func TestRunWithoutBridge(t *testing.T) {
	for _, mode := range []string{types.NetworkNone, types.NetworkHost} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			id := h.create(func(c *types.ContainerConfig) { c.NetworkMode = mode })
			var atResume []string
			h.proc.onResume = func(p *fakeProcess) {
				atResume = h.netLog.list()
				p.finish(0)
			}
			if code, err := Run(Options{ID: id}); code != 0 || err != nil {
				t.Fatalf("Run = %d, %v", code, err)
			}
			// Only the /etc files: no bridge, no firewall.
			if want := []string{"etc"}; !reflect.DeepEqual(atResume, want) {
				t.Errorf("network calls before Resume = %q, want %q", atResume, want)
			}
			want := network.EtcFiles{Hostname: id[:12], NetworkMode: mode}
			if h.etc.files != want || h.etc.dir != paths.ContainerDir(id) {
				t.Errorf("WriteEtcFiles(%s, %+v), want (%s, %+v)", h.etc.dir, h.etc.files, paths.ContainerDir(id), want)
			}
			// Cleanup still tries both: they are no-ops without a network.
			if got, want := h.netLog.list(), []string{"etc", "unpublish", "detach"}; !reflect.DeepEqual(got, want) {
				t.Errorf("network calls = %q, want %q", got, want)
			}
			if st := h.state(id); st.IP != "" {
				t.Errorf("IP = %q, want none", st.IP)
			}
		})
	}
}

func TestRunNetworkFailures(t *testing.T) {
	portErr := fmt.Errorf("host port 8080/tcp: %w", firewall.ErrPortAllocated)
	for _, tc := range []struct {
		name  string
		setup func(h *harness)
		want  string
		calls []string // network calls before the abort
	}{
		{"bridge setup", func(h *harness) { h.net.setupErr = errors.New("bridge: operation not supported") },
			"set up the bridge network: bridge: operation not supported", []string{"net-setup"}},
		{"firewall setup", func(h *harness) { h.fw.setupErr = errors.New("nf_tables missing") },
			"set up the firewall: nf_tables missing", []string{"net-setup", "fw-setup"}},
		{"attach", func(h *harness) { h.net.attachErr = errors.New("no free IP in 10.88.0.0/16") },
			"no free IP in 10.88.0.0/16", []string{"net-setup", "fw-setup", "attach"}},
		{"no IP", func(h *harness) { h.net.ip = "" },
			"no IP address allocated", []string{"net-setup", "fw-setup", "attach"}},
		{"port conflict", func(h *harness) { h.fw.publishErr = portErr },
			"port is already allocated", []string{"net-setup", "fw-setup", "attach", "publish"}},
		{"etc files", func(h *harness) { h.etc.err = errors.New("disk full") },
			"write /etc/hosts", []string{"net-setup", "fw-setup", "attach", "publish", "etc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			id := h.create(bridgeContainer)
			tc.setup(h)
			var startedErrs []error
			var atStarted *types.ContainerState
			code, err := Run(Options{ID: id, Started: func(err error) {
				startedErrs = append(startedErrs, err)
				atStarted = h.state(id)
			}})
			if code != 125 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run = %d, %v; want 125 and %q", code, err, tc.want)
			}
			if tc.name == "port conflict" && !errors.Is(err, firewall.ErrPortAllocated) {
				t.Errorf("Run error %v does not wrap firewall.ErrPortAllocated", err)
			}
			if len(startedErrs) != 1 || startedErrs[0] == nil || startedErrs[0].Error() != err.Error() {
				t.Errorf("Started calls = %v, want one with %v", startedErrs, err)
			}
			// The blocked child is aborted, never resumed.
			if !h.proc.aborted || h.proc.resumed {
				t.Errorf("child aborted %v, resumed %v; want aborted only", h.proc.aborted, h.proc.resumed)
			}
			// Cleanup releases whatever was set up, before the failure is reported.
			want := append(append([]string(nil), tc.calls...), "unpublish", "detach")
			if got := h.netLog.list(); !reflect.DeepEqual(got, want) {
				t.Errorf("network calls = %q, want %q", got, want)
			}
			if got := h.cg.callList(); got[len(got)-1] != "destroy" {
				t.Errorf("cgroup calls = %q, want Cleanup last", got)
			}
			if atStarted == nil || atStarted.Status != types.StatusStopped || codeString(atStarted.ExitCode) != "125" ||
				!strings.Contains(atStarted.Error, tc.want) || atStarted.IP != "" || atStarted.Pid != 0 {
				t.Errorf("state when Started was called = %+v, want stopped 125 with the error", atStarted)
			}
			if n := h.log.closeCount(); n != 1 {
				t.Errorf("log closed %d times, want 1", n)
			}
		})
	}
}

func TestRunNetworkFailureAutoRemove(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) {
		bridgeContainer(c)
		c.AutoRemove = true
	})
	h.fw.publishErr = fmt.Errorf("8080/tcp: %w", firewall.ErrPortAllocated)
	if code, err := Run(Options{ID: id}); code != 125 || !errors.Is(err, firewall.ErrPortAllocated) {
		t.Fatalf("Run = %d, %v; want 125 and ErrPortAllocated", code, err)
	}
	if containerDirExists(t, id) {
		t.Error("container left behind with AutoRemove")
	}
}

func TestCleanupNetwork(t *testing.T) {
	h := newHarness(t)
	id := strings.Repeat("c", 64)
	if err := Cleanup(id); err != nil {
		t.Fatal(err)
	}
	if got, want := h.netLog.list(), []string{"unpublish", "detach"}; !reflect.DeepEqual(got, want) {
		t.Errorf("network calls = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(h.fw.unpublished, []string{id}) || !reflect.DeepEqual(h.net.detachedID, []string{id}) {
		t.Errorf("Unpublish %q, Detach %q; want %s", h.fw.unpublished, h.net.detachedID, id)
	}

	// Every step is attempted; the errors are joined.
	h.fw.unpublishErr = errors.New("netlink: permission denied")
	h.net.detachErr = errors.New("ipam.json: corrupt")
	h.cg.destroyErr = errors.New("cgroup busy")
	h.st.unmountErr = errors.New("mount busy")
	err := Cleanup(id)
	for _, want := range []string{"unpublish ports: netlink: permission denied", "detach from the bridge network: ipam.json: corrupt",
		"cgroup busy", "mount busy"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Cleanup = %v, want it to contain %q", err, want)
		}
	}
	if got, want := h.netLog.list(), []string{"unpublish", "detach", "unpublish", "detach"}; !reflect.DeepEqual(got, want) {
		t.Errorf("network calls = %q, want %q", got, want)
	}
	if got, want := h.cg.callList(), []string{"destroy", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if got, want := h.st.callList(), []string{"unmount", "unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
}

func TestRemoveReleasesNetwork(t *testing.T) {
	h := newHarness(t)
	id := h.create(bridgeContainer)
	h.markStoppedAs(id, 0)
	if err := Remove(id); err != nil {
		t.Fatal(err)
	}
	if got, want := h.netLog.list(), []string{"unpublish", "detach"}; !reflect.DeepEqual(got, want) {
		t.Errorf("network calls = %q, want %q", got, want)
	}

	// A network failure keeps the container, so that rm can be retried.
	h = newHarness(t)
	id = h.create(bridgeContainer)
	h.markStoppedAs(id, 0)
	h.net.detachErr = errors.New("link busy")
	if err := Remove(id); err == nil || !strings.Contains(err.Error(), "link busy") {
		t.Fatalf("Remove = %v, want the Detach error", err)
	}
	if !containerDirExists(t, id) {
		t.Error("container deleted despite the network failure")
	}
	if calls := h.st.callList(); len(calls) != 1 || calls[0] != "unmount" {
		t.Errorf("storage calls = %q, want only Cleanup's unmount", calls)
	}
}

func TestReconcileReleasesNetwork(t *testing.T) {
	h := newHarness(t)
	id := h.create(bridgeContainer)
	h.setRunning(id, ctrPid, shimPid) // its shim is dead
	h.update(id, func(st *types.ContainerState) { st.IP = "10.88.0.9" })
	st, err := Reconcile(id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusStopped || st.IP != "" || st.Error != ShimDiedError {
		t.Errorf("state = %+v, want stopped without IP", st)
	}
	if got, want := h.netLog.list(), []string{"unpublish", "detach"}; !reflect.DeepEqual(got, want) {
		t.Errorf("network calls = %q, want %q", got, want)
	}
}
