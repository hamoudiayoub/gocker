package cli

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestHumanSize(t *testing.T) {
	for _, tc := range []struct {
		b    int64
		want string
	}{
		{-1, "0B"},
		{0, "0B"},
		{512, "512B"},
		{1023, "1023B"},
		{1024, "1KiB"},
		{1536, "1.5KiB"},
		{1024*1024 - 1, "1MiB"},
		{64 << 20, "64MiB"},
		{12*(1<<20) + 300*1024, "12.3MiB"},
		{1 << 30, "1GiB"},
		{8 << 30, "8GiB"},
		{7*(1<<30) + 680*(1<<20), "7.7GiB"},
		{3 << 40, "3TiB"},
	} {
		if got := humanSize(tc.b); got != tc.want {
			t.Errorf("humanSize(%d) = %q, want %q", tc.b, got, tc.want)
		}
	}
}

func TestCPUPercent(t *testing.T) {
	t0 := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	sample := func(usage int64, at time.Time) statsSample {
		return statsSample{stats: &types.Stats{CPUUsageUsec: usage}, at: at}
	}
	for _, tc := range []struct {
		prev, cur statsSample
		want      float64
	}{
		{sample(1_000_000, t0), sample(1_500_000, t0.Add(time.Second)), 50},
		{sample(0, t0), sample(2_000_000, t0.Add(time.Second)), 200},       // two CPUs
		{sample(0, t0), sample(250_000, t0.Add(500*time.Millisecond)), 50}, // shorter window
		{sample(5, t0), sample(5, t0.Add(time.Second)), 0},                 // idle
		{sample(9_000_000, t0), sample(1_000, t0.Add(time.Second)), 0},     // counter reset
		{sample(0, t0), sample(1_000, t0), 0},                              // no time elapsed
	} {
		if got := cpuPercent(tc.prev, tc.cur); got != tc.want {
			t.Errorf("cpuPercent(%d@%v, %d@%v) = %v, want %v", tc.prev.stats.CPUUsageUsec, tc.prev.at, tc.cur.stats.CPUUsageUsec, tc.cur.at, got, tc.want)
		}
	}
}

func TestNewStatsRow(t *testing.T) {
	t0 := time.Now()
	target := statsTarget{id: fullID("abc"), name: "web", up: true}
	prev := statsSample{stats: &types.Stats{CPUUsageUsec: 100}, at: t0}
	cur := statsSample{stats: &types.Stats{CPUUsageUsec: 100 + 250_000, MemoryCurrent: 16 << 20, MemoryMax: 64 << 20, PidsCurrent: 3}, at: t0.Add(time.Second)}
	want := statsRow{id: "abc000000000", name: "web", cpu: "25.00%", mem: "16MiB / 64MiB", memPerc: "25.00%", pids: "3"}
	if got := newStatsRow(target, prev, cur, 8<<30); got != want {
		t.Errorf("limited:\n got %+v\nwant %+v", got, want)
	}
	// memory.max "max": the host total is the limit.
	cur.stats.MemoryMax = 0
	want.mem, want.memPerc = "16MiB / 2GiB", "0.78%"
	if got := newStatsRow(target, prev, cur, 2<<30); got != want {
		t.Errorf("unlimited:\n got %+v\nwant %+v", got, want)
	}
	want.mem, want.memPerc = "16MiB / --", "--"
	if got := newStatsRow(target, prev, cur, 0); got != want {
		t.Errorf("unknown host memory:\n got %+v\nwant %+v", got, want)
	}
	// No first sample: no CPU figure.
	want = statsRow{id: "abc000000000", name: "web", cpu: "--", mem: "16MiB / 2GiB", memPerc: "0.78%", pids: "3"}
	if got := newStatsRow(target, statsSample{err: errors.New("gone")}, cur, 2<<30); got != want {
		t.Errorf("no previous sample:\n got %+v\nwant %+v", got, want)
	}
	want = statsRow{id: "abc000000000", name: "web", cpu: "--", mem: "-- / --", memPerc: "--", pids: "--"}
	if got := newStatsRow(target, prev, statsSample{err: errors.New("gone")}, 2<<30); got != want {
		t.Errorf("failed sample:\n got %+v\nwant %+v", got, want)
	}
}

func TestParseMemTotal(t *testing.T) {
	n, err := parseMemTotal("MemTotal:       16318592 kB\nMemFree:         1234 kB\n")
	if err != nil || n != 16318592*1024 {
		t.Errorf("parseMemTotal = %d, %v", n, err)
	}
	for _, bad := range []string{"", "MemFree: 3 kB\n", "MemTotal: lots kB\n", "MemTotal:\n"} {
		if _, err := parseMemTotal(bad); err == nil {
			t.Errorf("parseMemTotal(%q) succeeded", bad)
		}
	}
}

// fakeCounters returns stats whose CPU usage grows with each read.
func fakeCounters(f *fakeShim) *sync.Map {
	var reads sync.Map // id → number of reads
	f.stats = func(id string) (*types.Stats, error) {
		n, _ := reads.LoadOrStore(id, 0)
		reads.Store(id, n.(int)+1)
		switch id[:2] {
		case "a1":
			return &types.Stats{CPUUsageUsec: int64(n.(int)) * 5000, MemoryCurrent: 12*(1<<20) + 300*1024, MemoryMax: 64 << 20, PidsCurrent: 2}, nil
		case "c1":
			return &types.Stats{MemoryCurrent: 1 << 20, PidsCurrent: 1}, nil
		}
		return nil, errors.New("no such cgroup")
	}
	return &reads
}

var statsHeader = regexp.MustCompile(`^CONTAINER ID +NAME +CPU % +MEM USAGE / LIMIT +MEM % +PIDS$`)

func TestStatsNoStream(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	f.memTotal = 2 << 30
	now := time.Now()
	addContainer(t, store, "a1", "web", now, []string{"true"}, running)
	addContainer(t, store, "b1", "old", now.Add(-time.Hour), []string{"true"}, stoppedWith(0))
	addContainer(t, store, "c1", "worker", now.Add(-time.Minute), []string{"true"}, running)
	reads := fakeCounters(f)

	code, stdout, stderr := runCLI("stats", "--no-stream")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	t.Logf("stats --no-stream:\n%s", stdout)
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 3 || !statsHeader.MatchString(lines[0]) {
		t.Fatalf("stdout:\n%s", stdout)
	}
	if strings.Contains(stdout, "\033[") {
		t.Error("ANSI escape written to a non-terminal")
	}
	web := regexp.MustCompile(`^a10000000000 +web +\d+\.\d\d% +12\.3MiB / 64MiB +19\.21% +2$`)
	worker := regexp.MustCompile(`^c10000000000 +worker +0\.00% +1MiB / 2GiB +0\.05% +1$`)
	if !web.MatchString(lines[1]) || !worker.MatchString(lines[2]) {
		t.Errorf("rows:\n%s\n%s", lines[1], lines[2])
	}
	// Two samples per container, none for the stopped one.
	for _, id := range []string{fullID("a1"), fullID("c1")} {
		if n, _ := reads.Load(id); n != 2 {
			t.Errorf("%s read %v times, want 2", id[:2], n)
		}
	}
	if _, ok := reads.Load(fullID("b1")); ok {
		t.Error("stopped container sampled")
	}

	// Explicit containers: stopped ones show "--"; unknown ones fail.
	code, stdout, _ = runCLI("stats", "--no-stream", "old", "web")
	lines = strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if code != 0 || len(lines) != 3 || !regexp.MustCompile(`^b10000000000 +old +-- +-- / -- +-- +--$`).MatchString(lines[1]) ||
		!strings.HasPrefix(lines[2], "a10000000000   web") {
		t.Errorf("explicit: code %d, stdout:\n%s", code, stdout)
	}
	code, stdout, stderr = runCLI("stats", "--no-stream", "web", "nope")
	if code != 1 || stdout != "" || stderr != "gocker: no such container: nope\n" {
		t.Errorf("unknown: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// A running container whose cgroup cannot be read: "--" and a warning.
	addContainer(t, store, "d1", "broken", now.Add(-time.Second), []string{"true"}, running)
	code, stdout, stderr = runCLI("stats", "--no-stream", "broken")
	if code != 0 || !regexp.MustCompile(`(?m)^d10000000000 +broken +-- +-- / -- +-- +--$`).MatchString(stdout) ||
		!strings.Contains(stderr, "gocker: warning: stats of d10000000000: no such cgroup") {
		t.Errorf("broken: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestStatsNoContainers(t *testing.T) {
	setRoot(t)
	installFakeShim(t)
	statsInterval = time.Hour // must not wait with nothing to sample
	code, stdout, stderr := runCLI("stats", "--no-stream")
	if code != 0 || !statsHeader.MatchString(strings.TrimSuffix(stdout, "\n")) || stderr != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// lockedBuffer is a strings.Builder safe for one writer and one reader.
type lockedBuffer struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

func TestStatsStream(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	addContainer(t, store, "a1", "web", time.Now(), []string{"true"}, running)
	reads := fakeCounters(f)

	ctx, cancel := context.WithCancel(context.Background())
	var out, errb lockedBuffer
	done := make(chan error, 1)
	go func() { done <- showStats(ctx, store, nil, false, &out, &errb) }()
	waitFor(t, func() bool { return strings.Count(out.String(), "CONTAINER ID") >= 3 })

	// A container started meanwhile joins the table.
	addContainer(t, store, "c1", "late", time.Now(), []string{"true"}, running)
	waitFor(t, func() bool { return strings.Contains(out.String(), "c10000000000   late") })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("showStats = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("showStats did not return after cancel")
	}
	// Each refresh reuses the previous sample: one read per table, plus the first.
	tables := strings.Count(out.String(), "CONTAINER ID")
	if n, _ := reads.Load(fullID("a1")); n.(int) < tables || n.(int) > tables+2 {
		t.Errorf("%v reads for %d tables", n, tables)
	}
	if strings.Contains(out.String(), "\033[") || errb.String() != "" {
		t.Errorf("ANSI escape or stderr %q", errb.String())
	}
}
