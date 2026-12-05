package shim

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/network"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// fakeClock is a manual clock: Sleep advances it at once.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Sleep(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeProcess stands for a container init. It exits when finish is called
// (or when Resume fails or Abort is called).
type fakeProcess struct {
	pid       int
	resumeErr error
	onResume  func(p *fakeProcess)
	onSignal  func(p *fakeProcess, sig os.Signal)

	mu                  sync.Mutex
	resumed, aborted    bool
	signals             []os.Signal
	signalsBeforeResume int

	exitOnce sync.Once
	exit     chan int
	waitOnce sync.Once
	code     int
}

func newFakeProcess(pid int) *fakeProcess {
	return &fakeProcess{pid: pid, exit: make(chan int, 1)}
}

func (p *fakeProcess) Pid() int { return p.pid }

func (p *fakeProcess) Resume() error {
	p.mu.Lock()
	p.resumed = true
	p.mu.Unlock()
	if p.resumeErr != nil {
		p.finish(exitCodeOf(p.resumeErr))
		return p.resumeErr
	}
	if p.onResume != nil {
		p.onResume(p)
	}
	return nil
}

func (p *fakeProcess) Abort() error {
	p.mu.Lock()
	p.aborted = true
	p.mu.Unlock()
	p.finish(1)
	return nil
}

func (p *fakeProcess) Signal(sig os.Signal) error {
	p.mu.Lock()
	if !p.resumed {
		p.signalsBeforeResume++
	}
	p.signals = append(p.signals, sig)
	f := p.onSignal
	p.mu.Unlock()
	if f != nil {
		f(p, sig)
	}
	return nil
}

func (p *fakeProcess) finish(code int) { p.exitOnce.Do(func() { p.exit <- code }) }

func (p *fakeProcess) Wait() (int, error) {
	p.waitOnce.Do(func() { p.code = <-p.exit })
	return p.code, nil
}

func (p *fakeProcess) gotSignals() []os.Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]os.Signal(nil), p.signals...)
}

// fakeCgroups records the calls of the shim instead of touching cgroupfs.
type fakeCgroups struct {
	setupErr, createErr, openErr, killErr, destroyErr error
	oomKills                                          int64
	onKill                                            func(id string)

	mu        sync.Mutex
	calls     []string
	ids       map[string]bool
	resources types.Resources
	opened    []*os.File
}

func (c *fakeCgroups) record(call, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
	if id != "" {
		if c.ids == nil {
			c.ids = map[string]bool{}
		}
		c.ids[id] = true
	}
}

func (c *fakeCgroups) Setup() error {
	c.record("setup", "")
	return c.setupErr
}

func (c *fakeCgroups) Create(id string, r types.Resources) error {
	c.record("create", id)
	c.mu.Lock()
	c.resources = r
	c.mu.Unlock()
	return c.createErr
}

func (c *fakeCgroups) Open(id string) (*os.File, error) {
	c.record("open", id)
	if c.openErr != nil {
		return nil, c.openErr
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.opened = append(c.opened, f)
	c.mu.Unlock()
	return f, nil
}

func (c *fakeCgroups) Stats(id string) (*types.Stats, error) {
	c.record("stats", id)
	return &types.Stats{OOMKills: c.oomKills}, nil
}

func (c *fakeCgroups) Kill(id string) error {
	c.record("kill", id)
	if c.onKill != nil {
		c.onKill(id)
	}
	return c.killErr
}

func (c *fakeCgroups) Destroy(id string) error {
	c.record("destroy", id)
	return c.destroyErr
}

func (c *fakeCgroups) callList() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

// fakeStorage records the calls of the shim instead of mounting anything.
type fakeStorage struct {
	prepareErr, unmountErr, removeErr error
	// onCall runs for each call, after it is recorded.
	onCall func(call, id string)

	mu      sync.Mutex
	calls   []string
	diffIDs []string
}

func (s *fakeStorage) record(call, id string) {
	s.mu.Lock()
	s.calls = append(s.calls, call)
	f := s.onCall
	s.mu.Unlock()
	if f != nil {
		f(call, id)
	}
}

func (s *fakeStorage) PrepareRootfs(id string, diffIDs []string) (string, error) {
	s.mu.Lock()
	s.diffIDs = append([]string(nil), diffIDs...)
	s.mu.Unlock()
	s.record("prepare", id)
	if s.prepareErr != nil {
		return "", s.prepareErr
	}
	return paths.ContainerMerged(id), nil
}

func (s *fakeStorage) UnmountRootfs(id string) error {
	s.record("unmount", id)
	return s.unmountErr
}

func (s *fakeStorage) RemoveRootfs(id string) error {
	s.record("remove", id)
	return s.removeErr
}

func (s *fakeStorage) callList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// netLog records the calls of the network, firewall and /etc fakes in
// one list, so that tests can check their order.
type netLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *netLog) add(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
}

func (l *netLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

// fakeNetwork records the calls of the shim instead of creating links.
// Calls are logged as "net-setup", "attach", "detach".
type fakeNetwork struct {
	log                            *netLog
	setupErr, attachErr, detachErr error
	// ip is the address Attach returns.
	ip string

	mu         sync.Mutex
	attachID   string
	attachPid  int
	detachedID []string
}

func (n *fakeNetwork) Setup() error {
	n.log.add("net-setup")
	return n.setupErr
}

func (n *fakeNetwork) Attach(id string, pid int) (*types.NetworkAttachment, error) {
	n.log.add("attach")
	n.mu.Lock()
	n.attachID, n.attachPid = id, pid
	n.mu.Unlock()
	if n.attachErr != nil {
		return nil, n.attachErr
	}
	return &types.NetworkAttachment{IP: n.ip, PrefixLen: 16, Gateway: paths.Gateway, HostVeth: "veth" + id[:7]}, nil
}

func (n *fakeNetwork) Detach(id string) error {
	n.log.add("detach")
	n.mu.Lock()
	n.detachedID = append(n.detachedID, id)
	n.mu.Unlock()
	return n.detachErr
}

// fakeFirewall records the calls of the shim instead of touching nftables.
// Calls are logged as "fw-setup", "publish", "unpublish".
type fakeFirewall struct {
	log                                *netLog
	setupErr, publishErr, unpublishErr error

	mu           sync.Mutex
	publishID    string
	publishIP    string
	publishPorts []types.PortMapping
	unpublished  []string
}

func (f *fakeFirewall) Setup() error {
	f.log.add("fw-setup")
	return f.setupErr
}

func (f *fakeFirewall) Publish(id, ip string, ports []types.PortMapping) error {
	f.log.add("publish")
	f.mu.Lock()
	f.publishID, f.publishIP = id, ip
	f.publishPorts = append([]types.PortMapping(nil), ports...)
	f.mu.Unlock()
	return f.publishErr
}

func (f *fakeFirewall) Unpublish(id string) error {
	f.log.add("unpublish")
	f.mu.Lock()
	f.unpublished = append(f.unpublished, id)
	f.mu.Unlock()
	return f.unpublishErr
}

// fakeEtc replaces network.WriteEtcFiles; calls are logged as "etc".
type fakeEtc struct {
	log *netLog
	err error

	mu    sync.Mutex
	dir   string
	files network.EtcFiles
	n     int
}

func (e *fakeEtc) write(dir string, f network.EtcFiles) error {
	e.log.add("etc")
	e.mu.Lock()
	e.dir, e.files = dir, f
	e.n++
	e.mu.Unlock()
	return e.err
}

// installNetworkFakes points the network, firewall and /etc hooks at new
// fakes sharing one call log.
func installNetworkFakes() (*netLog, *fakeNetwork, *fakeFirewall, *fakeEtc) {
	l := &netLog{}
	n := &fakeNetwork{log: l, ip: "10.88.0.2"}
	f := &fakeFirewall{log: l}
	e := &fakeEtc{log: l}
	newNetwork = func() networkManager { return n }
	newFirewall = func() firewallManager { return f }
	writeEtcFiles = e.write
	return l, n, f, e
}

// fakeLog keeps container.log in memory.
type fakeLog struct {
	writeErr error

	mu      sync.Mutex
	streams map[string]*bytes.Buffer
	closed  int
}

type fakeLogStream struct {
	l    *fakeLog
	name string
}

func (s fakeLogStream) Write(p []byte) (int, error) {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	if s.l.writeErr != nil {
		return 0, s.l.writeErr
	}
	if s.l.streams == nil {
		s.l.streams = map[string]*bytes.Buffer{}
	}
	if s.l.streams[s.name] == nil {
		s.l.streams[s.name] = &bytes.Buffer{}
	}
	return s.l.streams[s.name].Write(p)
}

func (l *fakeLog) Stream(name string) io.Writer { return fakeLogStream{l: l, name: name} }

func (l *fakeLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed++
	return nil
}

func (l *fakeLog) text(name string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.streams[name]; b != nil {
		return b.String()
	}
	return ""
}

func (l *fakeLog) closeCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

// selfPid is the PID the shim believes it has in unit tests.
const selfPid = 500

// startTimeOf is the fake start time of every PID.
func startTimeOf(pid int) uint64 { return uint64(pid) * 10 }

// sentSignal is one call of the signalProcess hook.
type sentSignal struct {
	pid   int
	start uint64
	sig   os.Signal
}

// harness replaces every hook of the package with fakes and points
// GOCKER_ROOT at a temp dir.
type harness struct {
	t     *testing.T
	store *container.Store
	cg    *fakeCgroups
	st    *fakeStorage
	log   *fakeLog
	clock *fakeClock
	// Network, firewall and /etc fakes, with their shared call log.
	net    *fakeNetwork
	fw     *fakeFirewall
	etc    *fakeEtc
	netLog *netLog

	proc       *fakeProcess // returned by startProcess
	startErr   error
	onStart    func(opts runtime.StartOptions)
	openLogErr error
	// onSignalProcess runs for each signalProcess call (after recording).
	onSignalProcess func(pid int, sig os.Signal) error

	mu         sync.Mutex
	alive      map[int]bool
	sent       []sentSignal
	startOpts  *runtime.StartOptions
	startCalls int
	logPath    string
}

// saveHooks restores every package hook when the test ends.
func saveHooks(t *testing.T) {
	t.Helper()
	sp, nc, ns, ol := startProcess, newCgroups, newStorage, openLog
	nn, nf, we := newNetwork, newFirewall, writeEtcFiles
	pa, pst, sig := processAlive, processStartTime, signalProcess
	gp, n, sl := getpid, now, sleep
	pi, kw, st := pollInterval, killWait, spawnTimeout
	ot, pt, td := openTTY, proxyTTY, ttyDrainTimeout
	t.Cleanup(func() {
		startProcess, newCgroups, newStorage, openLog = sp, nc, ns, ol
		newNetwork, newFirewall, writeEtcFiles = nn, nf, we
		processAlive, processStartTime, signalProcess = pa, pst, sig
		getpid, now, sleep = gp, n, sl
		pollInterval, killWait, spawnTimeout = pi, kw, st
		openTTY, proxyTTY, ttyDrainTimeout = ot, pt, td
	})
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	t.Setenv("GOCKER_ROOT", t.TempDir())
	saveHooks(t)
	h := &harness{
		t:     t,
		store: container.NewStore(paths.ContainersDir()),
		cg:    &fakeCgroups{},
		st:    &fakeStorage{},
		log:   &fakeLog{},
		clock: newFakeClock(),
		proc:  newFakeProcess(4242),
		alive: map[int]bool{},
	}
	h.netLog, h.net, h.fw, h.etc = installNetworkFakes()
	startProcess = func(opts runtime.StartOptions) (process, error) {
		h.mu.Lock()
		h.startCalls++
		h.startOpts = &opts
		h.mu.Unlock()
		if h.startErr != nil {
			return nil, h.startErr
		}
		if h.onStart != nil {
			h.onStart(opts)
		}
		return h.proc, nil
	}
	newCgroups = func() cgroupManager { return h.cg }
	newStorage = func() rootfsStore { return h.st }
	openLog = func(path string) (logSink, error) {
		h.mu.Lock()
		h.logPath = path
		h.mu.Unlock()
		if h.openLogErr != nil {
			return nil, h.openLogErr
		}
		return h.log, nil
	}
	processAlive = func(pid int, start uint64) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.alive[pid] && (start == 0 || start == startTimeOf(pid))
	}
	processStartTime = func(pid int) (uint64, error) { return startTimeOf(pid), nil }
	signalProcess = func(pid int, start uint64, sig os.Signal) error {
		h.mu.Lock()
		h.sent = append(h.sent, sentSignal{pid, start, sig})
		f := h.onSignalProcess
		h.mu.Unlock()
		if f != nil {
			return f(pid, sig)
		}
		return nil
	}
	getpid = func() int { return selfPid }
	now = h.clock.Now
	sleep = h.clock.Sleep
	return h
}

func (h *harness) setAlive(pid int, alive bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.alive[pid] = alive
}

func (h *harness) sentSignals() []sentSignal {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]sentSignal(nil), h.sent...)
}

// create stores a new created container, after mutate edits its config.
func (h *harness) create(mutate func(*types.ContainerConfig)) string {
	h.t.Helper()
	id, err := container.NewID()
	if err != nil {
		h.t.Fatal(err)
	}
	cfg := &types.ContainerConfig{
		ID:          id,
		Name:        "c-" + id[:8],
		RootfsDir:   "/rootfs",
		Args:        []string{"/probe", "sleep", "1"},
		Hostname:    id[:12],
		NetworkMode: types.NetworkNone,
		CreatedAt:   h.clock.Now(),
	}
	if mutate != nil {
		mutate(cfg)
	}
	if _, err := h.store.Create(cfg); err != nil {
		h.t.Fatal(err)
	}
	return id
}

// update edits the state of id.
func (h *harness) update(id string, fn func(*types.ContainerState)) {
	h.t.Helper()
	if _, err := h.store.UpdateState(id, func(st *types.ContainerState) error {
		fn(st)
		return nil
	}); err != nil {
		h.t.Fatal(err)
	}
}

// setRunning records id as running with PID 1 pid under shim shimPid.
func (h *harness) setRunning(id string, pid, shimPid int) {
	h.t.Helper()
	h.update(id, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid, st.PidStartTime = pid, startTimeOf(pid)
		st.ShimPid, st.ShimStartTime = shimPid, startTimeOf(shimPid)
		st.StartedAt = h.clock.Now()
	})
}

// markStoppedAs is what a live shim does when the container exits.
func (h *harness) markStoppedAs(id string, code int) {
	h.t.Helper()
	h.update(id, func(st *types.ContainerState) {
		st.Status = types.StatusStopped
		st.ExitCode = &code
		st.FinishedAt = h.clock.Now()
		clearProcesses(st)
	})
}

func (h *harness) state(id string) *types.ContainerState {
	h.t.Helper()
	st, err := h.store.LoadState(id)
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

// codeString formats an exit code that may be nil.
func codeString(p *int) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprint(*p)
}
