//go:build linux

// Command probe is a tiny static program that the integration tests put
// alone in a rootfs and run as the container process to observe what it sees.
//
//	probe pid               print os.Getpid()
//	probe hostname          print the hostname
//	probe ls <dir>          print the entries of dir, sorted, one per line
//	probe ps                print the numeric entries of /proc, sorted
//	probe exit <n>          exit with status n
//	probe env               print the environment, sorted, one per line
//	probe echo-stderr <msg> print the arguments to stderr
//	probe cat <file>        copy file to stdout
//	probe pwd               print the working directory
//
// Phase 2 (resources and lifecycle):
//
//	probe sleep <sec>        sleep (fractional seconds allowed), then exit 0
//	probe spin <sec>         busy-loop for <sec> of wall time, print "cpu_ms <n>"
//	                         (CPU time consumed by the process)
//	probe alloc <MiB>        allocate and touch <MiB> MiB, print "allocated <MiB>"
//	probe spawn <n>          start up to <n> "probe sleep 30" children; print
//	                         "started <k>" (and "spawn error: ..." on stderr if
//	                         one failed), kill the children, exit 0
//	probe orphans <n>        create <n> orphaned grandchildren that exit after
//	                         0.2 s, wait 1 s, print "zombies <k>": the zombies
//	                         left in the PID namespace (none if PID 1 reaps)
//	probe trap               print "ready", wait for SIGTERM or SIGINT, print
//	                         "got SIGTERM" or "got SIGINT", exit 0
//	probe ignore-term <sec>  ignore SIGTERM and SIGINT (SIG_IGN), print "ready",
//	                         sleep: like a PID 1 without handlers, only SIGKILL
//	                         stops it (a plain Go program as PID 1 exits with
//	                         status 2 on SIGTERM: the Go runtime handles it)
//	probe ticker <n> <ms>    print "tick <i>" to stdout every <ms> ms, <n>
//	                         times (forever if n is 0); every third tick also
//	                         prints "tock <i>" to stderr
//
// Errors are printed to stderr with exit status 1. Build it with
// CGO_ENABLED=0 so that it needs nothing else in the rootfs.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: probe <command> [args...] (see the package comment)")
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "pid":
		fmt.Println(os.Getpid())
	case "hostname":
		h, err := os.Hostname()
		check(err)
		fmt.Println(h)
	case "ls":
		need(args, 1)
		entries, err := os.ReadDir(args[0])
		check(err)
		for _, e := range entries { // ReadDir sorts by name
			fmt.Println(e.Name())
		}
	case "ps":
		entries, err := os.ReadDir("/proc")
		check(err)
		var pids []int
		for _, e := range entries {
			if pid, err := strconv.Atoi(e.Name()); err == nil {
				pids = append(pids, pid)
			}
		}
		sort.Ints(pids)
		for _, pid := range pids {
			fmt.Println(pid)
		}
	case "exit":
		need(args, 1)
		n, err := strconv.Atoi(args[0])
		check(err)
		os.Exit(n)
	case "env":
		env := os.Environ()
		sort.Strings(env)
		for _, kv := range env {
			fmt.Println(kv)
		}
	case "echo-stderr":
		fmt.Fprintln(os.Stderr, strings.Join(args, " "))
	case "cat":
		need(args, 1)
		f, err := os.Open(args[0])
		check(err)
		_, err = io.Copy(os.Stdout, f)
		check(err)
		check(f.Close())
	case "pwd":
		wd, err := os.Getwd()
		check(err)
		fmt.Println(wd)
	case "sleep":
		need(args, 1)
		time.Sleep(seconds(args[0]))
	case "spin":
		need(args, 1)
		spin(seconds(args[0]))
	case "alloc":
		need(args, 1)
		alloc(atoi(args[0]))
	case "spawn":
		need(args, 1)
		spawn(atoi(args[0]))
	case "orphans":
		need(args, 1)
		orphans(atoi(args[0]))
	case "orphan-parent": // internal: start a short-lived child and exit at once
		check(exec.Command(self(), "sleep", "0.2").Start())
	case "trap":
		trap()
	case "ignore-term":
		need(args, 1)
		signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
		fmt.Println("ready")
		time.Sleep(seconds(args[0]))
	case "ticker":
		need(args, 2)
		ticker(atoi(args[0]), time.Duration(atoi(args[1]))*time.Millisecond)
	default:
		fail("unknown command " + strconv.Quote(cmd))
	}
}

// spin burns CPU for d of wall time and reports the CPU time it got.
func spin(d time.Duration) {
	deadline := time.Now().Add(d)
	x := 0
	for time.Now().Before(deadline) {
		for i := 0; i < 100000; i++ {
			x += i
		}
	}
	var ru syscall.Rusage
	check(syscall.Getrusage(syscall.RUSAGE_SELF, &ru))
	cpu := time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	fmt.Printf("cpu_ms %d\n", cpu.Milliseconds())
	if x == 42 { // keep the loop from being optimised away
		fmt.Println()
	}
}

// alloc allocates mib MiB and writes to every page so it is really resident.
func alloc(mib int) {
	const page = 4096
	bufs := make([][]byte, 0, mib)
	for i := 0; i < mib; i++ {
		b := make([]byte, 1<<20)
		for j := 0; j < len(b); j += page {
			b[j] = 1
		}
		bufs = append(bufs, b)
	}
	fmt.Printf("allocated %d\n", len(bufs))
}

// spawn starts up to n sleeping children, reports how many started, then
// kills them. Under pids.max the fork eventually fails with EAGAIN.
func spawn(n int) {
	var cmds []*exec.Cmd
	for i := 0; i < n; i++ {
		c := exec.Command(self(), "sleep", "30")
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "spawn error:", err)
			break
		}
		cmds = append(cmds, c)
	}
	fmt.Printf("started %d\n", len(cmds))
	for _, c := range cmds {
		c.Process.Kill()
		c.Wait()
	}
}

// orphans makes n grandchildren whose parent exits at once, so they are
// re-parented to PID 1 of the namespace. Once they exit, they stay zombies
// unless PID 1 reaps them (gocker --init does; this probe as PID 1 does not).
func orphans(n int) {
	for i := 0; i < n; i++ {
		check(exec.Command(self(), "orphan-parent").Run())
	}
	time.Sleep(time.Second)
	fmt.Printf("zombies %d\n", countZombies())
}

// countZombies counts the processes in state Z visible in /proc.
func countZombies() int {
	entries, err := os.ReadDir("/proc")
	check(err)
	n := 0
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ...: the state follows the last ')'.
		s := string(data)
		if i := strings.LastIndexByte(s, ')'); i >= 0 && i+2 < len(s) && s[i+2] == 'Z' {
			n++
		}
	}
	return n
}

// trap waits for SIGTERM or SIGINT and exits 0, like a well-behaved server.
func trap() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	fmt.Println("ready")
	if <-ch == syscall.SIGINT {
		fmt.Println("got SIGINT")
	} else {
		fmt.Println("got SIGTERM")
	}
}

// ticker prints numbered lines on stdout (and every third on stderr).
func ticker(n int, every time.Duration) {
	out := bufio.NewWriter(os.Stdout)
	for i := 1; n == 0 || i <= n; i++ {
		fmt.Fprintf(out, "tick %d\n", i)
		check(out.Flush())
		if i%3 == 0 {
			fmt.Fprintf(os.Stderr, "tock %d\n", i)
		}
		if n == 0 || i < n {
			time.Sleep(every)
		}
	}
}

// self is the path of the probe binary, re-executed for children.
func self() string {
	p, err := os.Executable()
	if err != nil {
		return "/probe"
	}
	return p
}

func seconds(s string) time.Duration {
	f, err := strconv.ParseFloat(s, 64)
	check(err)
	return time.Duration(f * float64(time.Second))
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	check(err)
	return n
}

func need(args []string, n int) {
	if len(args) < n {
		fail(fmt.Sprintf("%s: need %d argument(s)", os.Args[1], n))
	}
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "probe:", msg)
	os.Exit(1)
}
