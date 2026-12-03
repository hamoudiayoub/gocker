package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// statsInterval is the time between the two samples of a refresh, and
// between refreshes (replaced by tests).
var statsInterval = time.Second

// clearScreen moves the cursor home and clears the terminal (ANSI).
const clearScreen = "\033[2J\033[H"

// noValue is shown for a figure that cannot be measured.
const noValue = "--"

func newStatsCmd() *cobra.Command {
	var noStream bool
	cmd := &cobra.Command{
		Use:   "stats [--no-stream] [container...]",
		Short: "Show the resource usage of containers (running ones by default)",
		Long: "Show the CPU, memory and process usage of containers, refreshed every second\n" +
			"until interrupted (Ctrl-C), or once with --no-stream. CPU % is the CPU time used\n" +
			"over one second of wall time (100% = one CPU); the memory limit of a container\n" +
			"without -m is the host's total memory.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return showStats(ctx, newStore(), args, noStream, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	cmd.Flags().BoolVar(&noStream, "no-stream", false, "Print one table and exit")
	return cmd
}

// statsTarget is a container shown by stats.
type statsTarget struct {
	id, name string
	up       bool
}

// statsSample is one reading of a container's cgroup counters.
type statsSample struct {
	stats *types.Stats
	at    time.Time
	err   error
}

func takeSample(id string) statsSample {
	st, err := readStats(id)
	return statsSample{stats: st, at: time.Now(), err: err}
}

// statsRow is one formatted line of the stats table.
type statsRow struct {
	id, name, cpu, mem, memPerc, pids string
}

// showStats prints the stats table: once with noStream, else every
// statsInterval until ctx is cancelled. Each table compares two samples
// taken statsInterval apart. Without refs it shows the running containers
// (listed again at each refresh); with refs, those containers, stopped
// ones with "--".
func showStats(ctx context.Context, store *container.Store, refs []string, noStream bool, out, errOut io.Writer) error {
	var fixed []statsTarget
	for _, ref := range refs {
		id, err := store.Resolve(ref)
		if err != nil {
			return &exitError{code: 1, err: err}
		}
		cfg, err := store.LoadConfig(id)
		if err != nil {
			return &exitError{code: 1, err: err}
		}
		fixed = append(fixed, statsTarget{id: id, name: cfg.Name})
	}
	memTotal, err := hostMemTotal()
	if err != nil {
		memTotal = 0
		if noStream {
			fmt.Fprintf(errOut, "gocker: warning: host memory: %v\n", err)
		}
	}
	clearTerm := !noStream && isTerminal(out)

	prev := map[string]statsSample{}
	for {
		targets, err := statsTargets(store, len(refs) > 0, fixed, errOut)
		if err != nil {
			return &exitError{code: 1, err: err}
		}
		anyUp := false
		for _, t := range targets {
			if !t.up {
				continue
			}
			anyUp = true
			if _, ok := prev[t.id]; !ok {
				prev[t.id] = takeSample(t.id)
			}
		}
		if anyUp || !noStream {
			if !sleepCtx(ctx, statsInterval) {
				return nil
			}
		}
		cur := map[string]statsSample{}
		rows := make([]statsRow, 0, len(targets))
		for _, t := range targets {
			if !t.up {
				rows = append(rows, placeholderRow(t))
				continue
			}
			c := takeSample(t.id)
			cur[t.id] = c
			if c.err != nil && noStream {
				fmt.Fprintf(errOut, "gocker: warning: stats of %s: %v\n", shortID(t.id), c.err)
			}
			rows = append(rows, newStatsRow(t, prev[t.id], c, memTotal))
		}
		if clearTerm {
			io.WriteString(out, clearScreen)
		}
		if err := writeStatsTable(out, rows); err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write output: %w", err)}
		}
		if noStream {
			return nil
		}
		prev = cur
	}
}

// statsTargets returns the containers of the next table: the fixed ones
// (explicit references) with their current status, or else every running
// container. Running containers go through shim.Reconcile.
func statsTargets(store *container.Store, explicit bool, fixed []statsTarget, errOut io.Writer) ([]statsTarget, error) {
	if explicit {
		out := make([]statsTarget, len(fixed))
		for i, t := range fixed {
			t.up = false
			st, err := store.LoadState(t.id)
			if err == nil {
				st, err = currentState(t.id, st)
			}
			if err == nil {
				t.up = isUp(st)
			}
			out[i] = t
		}
		return out, nil
	}
	list, err := store.List()
	if err != nil {
		return nil, err
	}
	var out []statsTarget
	for _, c := range list {
		if !isUp(c.State) {
			continue
		}
		st, err := currentState(c.Config.ID, c.State)
		if errors.Is(err, container.ErrNotFound) {
			continue
		}
		if err != nil {
			fmt.Fprintf(errOut, "gocker: warning: reconcile container %s: %v\n", shortID(c.Config.ID), err)
			st = c.State
		}
		if isUp(st) {
			out = append(out, statsTarget{id: c.Config.ID, name: c.Config.Name, up: true})
		}
	}
	return out, nil
}

// sleepCtx waits for d; it reports false when ctx was cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func placeholderRow(t statsTarget) statsRow {
	return statsRow{id: shortID(t.id), name: t.name, cpu: noValue, mem: noValue + " / " + noValue, memPerc: noValue, pids: noValue}
}

// newStatsRow formats the figures of cur, and the CPU usage between prev
// and cur. A memory limit of 0 ("max") is replaced by hostMem.
func newStatsRow(t statsTarget, prev, cur statsSample, hostMem int64) statsRow {
	r := placeholderRow(t)
	if cur.err != nil || cur.stats == nil {
		return r
	}
	if prev.err == nil && prev.stats != nil {
		r.cpu = formatPercent(cpuPercent(prev, cur))
	}
	usage := cur.stats.MemoryCurrent
	limit := cur.stats.MemoryMax
	if limit <= 0 {
		limit = hostMem
	}
	if limit > 0 {
		r.mem = humanSize(usage) + " / " + humanSize(limit)
		r.memPerc = formatPercent(float64(usage) / float64(limit) * 100)
	} else {
		r.mem = humanSize(usage) + " / " + noValue
	}
	r.pids = strconv.FormatInt(cur.stats.PidsCurrent, 10)
	return r
}

// cpuPercent is the CPU time used between two samples over the wall time
// between them, in percent of one CPU: Δusage_usec / Δwall_µs × 100.
func cpuPercent(prev, cur statsSample) float64 {
	wall := cur.at.Sub(prev.at).Microseconds()
	used := cur.stats.CPUUsageUsec - prev.stats.CPUUsageUsec
	if wall <= 0 || used <= 0 {
		return 0
	}
	return float64(used) / float64(wall) * 100
}

func formatPercent(p float64) string { return fmt.Sprintf("%.2f%%", p) }

// humanSize renders a byte count with binary units and at most one
// decimal: "512B", "1.5KiB", "12.3MiB", "64MiB".
func humanSize(b int64) string {
	if b < 0 {
		b = 0
	}
	if b < 1024 {
		return strconv.FormatInt(b, 10) + "B"
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	v := float64(b) / 1024
	i := 0
	for i < len(units)-1 && math.Round(v*10)/10 >= 1024 {
		v /= 1024
		i++
	}
	s := strconv.FormatFloat(v, 'f', 1, 64)
	return strings.TrimSuffix(s, ".0") + units[i]
}

func writeStatsTable(out io.Writer, rows []statsRow) error {
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "CONTAINER ID\tNAME\tCPU %\tMEM USAGE / LIMIT\tMEM %\tPIDS")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.id, r.name, r.cpu, r.mem, r.memPerc, r.pids)
	}
	return w.Flush()
}

// readHostMemTotal returns MemTotal from /proc/meminfo, in bytes.
func readHostMemTotal() (int64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return parseMemTotal(string(data))
}

// parseMemTotal extracts MemTotal (in kB) from the content of /proc/meminfo.
func parseMemTotal(meminfo string) (int64, error) {
	for _, line := range strings.Split(meminfo, "\n") {
		rest, ok := strings.CutPrefix(line, "MemTotal:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			break
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("parse MemTotal %q in /proc/meminfo", strings.TrimSpace(rest))
		}
		if len(f) > 1 && strings.EqualFold(f[1], "kB") {
			n *= 1024
		}
		return n, nil
	}
	return 0, errors.New("no MemTotal in /proc/meminfo")
}
