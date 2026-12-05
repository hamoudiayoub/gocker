//go:build linux

// Command gocker-bench measures Gocker and prints a Markdown report: every
// number in the README comes from here (scripts/bench.sh runs it).
//
//	gocker-bench -gocker /usr/local/bin/gocker [-image alpine:3.20] [-n 50]
//	             [-density 50] [-pull python:3.12-slim] [-out docs/benchmarks.md]
//
// It needs root and Linux, uses its own temporary GOCKER_ROOT, and removes
// every container it creates. Measurements:
//
//   - cold start: `gocker run --rm <image> true`, n times, without network
//     and with the bridge network (wall time of the whole command);
//   - detached start: `gocker run -d <image> sleep`, until the ID is printed;
//   - exec: `gocker exec <container> true`, n times;
//   - shim memory: VmRSS of the shims of the detached containers;
//   - density: how long starting -density containers takes and how much
//     memory (MemAvailable) they use;
//   - pull throughput (optional, needs Internet): `gocker pull` of -pull into
//     an empty store, compressed bytes per second.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	gockerBin = flag.String("gocker", "gocker", "gocker binary")
	image     = flag.String("image", "alpine:3.20", "image used for the runs")
	n         = flag.Int("n", 50, "repetitions of each latency measurement")
	density   = flag.Int("density", 50, "containers started for the density measurement (0 to skip)")
	pullImage = flag.String("pull", "", "image pulled for the throughput measurement (empty to skip)")
	out       = flag.String("out", "", "also write the report to this file")
)

func main() {
	flag.Parse()
	if os.Geteuid() != 0 {
		fatal("gocker-bench needs root")
	}
	root, err := os.MkdirTemp("", "gocker-bench-")
	check(err)
	defer os.RemoveAll(root)
	env := append(os.Environ(), "GOCKER_ROOT="+root)

	var rep bytes.Buffer
	w := io.MultiWriter(os.Stdout, &rep)
	header(w)

	fmt.Fprintf(os.Stderr, "pulling %s...\n", *image)
	mustGocker(env, "pull", *image)

	fmt.Fprintln(w, "| Measurement | Runs | p50 | p95 | p99 | mean |")
	fmt.Fprintln(w, "|---|---:|---:|---:|---:|---:|")
	row(w, "Cold start, `run --rm --network none "+*image+" true`",
		repeat(*n, func() { mustGocker(env, "run", "--rm", "--network", "none", *image, "true") }))
	row(w, "Cold start, `run --rm "+*image+" true` (bridge network)",
		repeat(*n, func() { mustGocker(env, "run", "--rm", *image, "true") }))

	// Detached containers: start latency, then exec latency and shim memory.
	var ids []string
	detached := repeat(minInt(*n, 20), func() {
		out := mustGocker(env, "run", "-d", "--network", "none", *image, "sleep", "3600")
		ids = append(ids, strings.TrimSpace(out))
	})
	row(w, "Detached start, `run -d --network none "+*image+" sleep 3600`", detached)
	row(w, "`exec <container> true`", repeat(*n, func() { mustGocker(env, "exec", ids[0], "true") }))
	fmt.Fprintln(w)

	var rss []float64
	for _, id := range ids {
		if kb := shimRSS(root, id); kb > 0 {
			rss = append(rss, kb/1024)
		}
	}
	if len(rss) > 0 {
		sort.Float64s(rss)
		fmt.Fprintf(w, "Shim memory (VmRSS of `gocker shim`, %d detached containers): median %.1f MiB, max %.1f MiB.\n\n",
			len(rss), rss[len(rss)/2], rss[len(rss)-1])
	}
	removeAll(env, ids)

	if *density > 0 {
		before := memAvailableKiB()
		start := time.Now()
		var dense []string
		for i := 0; i < *density; i++ {
			out, err := gocker(env, "run", "-d", "--network", "none", *image, "sleep", "3600")
			if err != nil {
				fmt.Fprintf(w, "Density: container %d failed to start: %v\n\n", i+1, err)
				break
			}
			dense = append(dense, strings.TrimSpace(out))
		}
		elapsed := time.Since(start)
		time.Sleep(2 * time.Second) // let the memory settle
		used := float64(before-memAvailableKiB()) / 1024
		fmt.Fprintf(w, "Density: %d detached containers started in %.1f s (%.0f ms each); "+
			"they use %.0f MiB of memory in all, %.1f MiB per container (shim + process + kernel).\n\n",
			len(dense), elapsed.Seconds(), float64(elapsed.Milliseconds())/float64(maxInt(len(dense), 1)),
			used, used/float64(maxInt(len(dense), 1)))
		removeAll(env, dense)
	}

	if *pullImage != "" {
		pullRoot, err := os.MkdirTemp("", "gocker-bench-pull-")
		check(err)
		defer os.RemoveAll(pullRoot)
		start := time.Now()
		_, err = gocker(append(os.Environ(), "GOCKER_ROOT="+pullRoot), "pull", *pullImage)
		elapsed := time.Since(start)
		if err != nil {
			fmt.Fprintf(w, "Pull of %s failed: %v\n\n", *pullImage, err)
		} else {
			mb := float64(dirSize(filepath.Join(pullRoot, "blobs"))) / 1e6
			fmt.Fprintf(w, "Pull: `%s`, %.1f MB compressed, in %.1f s: %.1f MB/s "+
				"(network-bound: depends on the connection to Docker Hub).\n\n",
				*pullImage, mb, elapsed.Seconds(), mb/elapsed.Seconds())
		}
	}

	if *out != "" {
		check(os.WriteFile(*out, rep.Bytes(), 0o644))
	}
}

// header prints the title and the machine the numbers come from.
func header(w io.Writer) {
	fmt.Fprintln(w, "# Gocker benchmarks")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Generated by `cmd/gocker-bench` on %s.\n\n", time.Now().UTC().Format("2006-01-02"))
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fmt.Fprintf(w, "- Kernel: %s\n", strings.TrimSpace(string(kernel)))
	fmt.Fprintf(w, "- CPU: %s, %d logical CPUs\n", cpuModel(), runtime.NumCPU())
	fmt.Fprintf(w, "- Memory: %.1f GiB\n", float64(memTotalKiB())/1024/1024)
	version, _ := gocker(nil, "version")
	if v := strings.TrimSpace(version); v != "" {
		fmt.Fprintf(w, "- Gocker: %s\n", v)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Latencies are the wall time of the whole `gocker` command, as a user sees it.")
	fmt.Fprintln(w)
}

func row(w io.Writer, name string, d []time.Duration) {
	if len(d) == 0 {
		return
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	var sum time.Duration
	for _, x := range s {
		sum += x
	}
	pct := func(p float64) time.Duration { return s[int(p*float64(len(s)-1)+0.5)] }
	fmt.Fprintf(w, "| %s | %d | %s | %s | %s | %s |\n", name, len(s),
		ms(pct(0.50)), ms(pct(0.95)), ms(pct(0.99)), ms(sum/time.Duration(len(s))))
}

func ms(d time.Duration) string { return fmt.Sprintf("%.0f ms", float64(d.Microseconds())/1000) }

func repeat(times int, f func()) []time.Duration {
	var d []time.Duration
	for i := 0; i < times; i++ {
		start := time.Now()
		f()
		d = append(d, time.Since(start))
	}
	return d
}

func gocker(env []string, args ...string) (string, error) {
	cmd := exec.Command(*gockerBin, args...)
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("gocker %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func mustGocker(env []string, args ...string) string {
	out, err := gocker(env, args...)
	check(err)
	return out
}

func removeAll(env []string, ids []string) {
	for _, id := range ids {
		gocker(env, "rm", "-f", id)
	}
}

// shimRSS returns the VmRSS in KiB of the shim of container id.
func shimRSS(root, id string) float64 {
	data, err := os.ReadFile(filepath.Join(root, "containers", id, "state.json"))
	if err != nil {
		return 0
	}
	var st struct {
		ShimPid int `json:"shimPid"`
	}
	if json.Unmarshal(data, &st) != nil || st.ShimPid == 0 {
		return 0
	}
	return statusKiB(fmt.Sprintf("/proc/%d/status", st.ShimPid), "VmRSS:")
}

func statusKiB(path, field string) float64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, field) {
			f := strings.Fields(line)
			if len(f) >= 2 {
				v, _ := strconv.ParseFloat(f[1], 64)
				return v
			}
		}
	}
	return 0
}

func memAvailableKiB() int64 { return int64(statusKiB("/proc/meminfo", "MemAvailable:")) }
func memTotalKiB() int64     { return int64(statusKiB("/proc/meminfo", "MemTotal:")) }

func cpuModel() string {
	data, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return "unknown CPU"
}

func dirSize(dir string) int64 {
	var total int64
	filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func check(err error) {
	if err != nil {
		fatal(err.Error())
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "gocker-bench:", msg)
	os.Exit(1)
}
