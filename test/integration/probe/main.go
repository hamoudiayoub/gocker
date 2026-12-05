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
// Phase 3 (images):
//
//	probe id                 print "uid=<u> gid=<g> groups=<g1,g2...>" (groups
//	                         sorted, comma-separated, empty if none)
//	probe write <file> <s>   create or truncate file with content s
//
// Phase 4 (networking):
//
//	probe listen <port> [msg] print "listening", then serve HTTP on :port; every
//	                         request gets msg (default "hello from <hostname>")
//	                         and a newline
//	probe get <url>          HTTP GET (5 s timeout), print the body
//	probe ip                 print "<iface> <addr/prefix>" for every IPv4
//	                         address, sorted, then "default via <gw>" if any
//	probe resolve <name>     print the addresses of name (Go resolver: reads
//	                         /etc/hosts and /etc/resolv.conf), sorted
//
// Phase 5 (exec, tty, volumes, security):
//
//	probe caps               print the CapInh, CapPrm, CapEff, CapBnd, CapAmb,
//	                         NoNewPrivs and Seccomp lines of /proc/self/status
//	                         as "<Field> <value>"
//	probe try <op>           attempt a privileged operation and print "ok" or
//	                         the errno name ("EPERM"...), always exiting 0.
//	                         ops: mount (tmpfs on /tmp), reboot (CAD_OFF:
//	                         harmless), unshare (CLONE_NEWNS), keyctl,
//	                         sethostname, chown (/probe to 1000:1000),
//	                         rawsocket (AF_INET SOCK_RAW)
//	probe tty                print "tty <rows>x<cols>" if stdin is a terminal,
//	                         else "notty"
//	probe readlink <path>    print the target of a symbolic link
//
// Phase 7 (build):
//
//	probe rm <path>          remove a file or an empty directory
//
// Errors are printed to stderr with exit status 1. Build it with
// CGO_ENABLED=0 so that it needs nothing else in the rootfs.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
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
	case "id":
		groups, err := os.Getgroups()
		check(err)
		sort.Ints(groups)
		gs := make([]string, len(groups))
		for i, g := range groups {
			gs[i] = strconv.Itoa(g)
		}
		fmt.Printf("uid=%d gid=%d groups=%s\n", os.Getuid(), os.Getgid(), strings.Join(gs, ","))
	case "write":
		need(args, 2)
		check(os.WriteFile(args[0], []byte(args[1]), 0o644))
	case "listen":
		need(args, 1)
		listen(args[0], args[1:])
	case "get":
		need(args, 1)
		httpGet(args[0])
	case "ip":
		printIPs()
	case "resolve":
		need(args, 1)
		addrs, err := net.DefaultResolver.LookupHost(context.Background(), args[0])
		check(err)
		sort.Strings(addrs)
		for _, a := range addrs {
			fmt.Println(a)
		}
	case "caps":
		data, err := os.ReadFile("/proc/self/status")
		check(err)
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, ":")
			switch k {
			case "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp":
				if ok {
					fmt.Println(k, strings.TrimSpace(v))
				}
			}
		}
	case "rm":
		need(args, 1)
		check(os.Remove(args[0]))
	case "readlink":
		need(args, 1)
		target, err := os.Readlink(args[0])
		check(err)
		fmt.Println(target)
	case "try":
		need(args, 1)
		fmt.Println(errnoName(try(args[0])))
	case "tty":
		ws, err := unixWinsize(0)
		if err != nil {
			fmt.Println("notty")
		} else {
			fmt.Printf("tty %dx%d\n", ws[0], ws[1])
		}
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

// listen serves HTTP on :port, answering every request with msg.
func listen(port string, rest []string) {
	msg := strings.Join(rest, " ")
	if msg == "" {
		h, _ := os.Hostname()
		msg = "hello from " + h
	}
	ln, err := net.Listen("tcp", ":"+port)
	check(err)
	fmt.Println("listening")
	check(http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, msg)
	})))
}

// httpGet prints the body of url.
func httpGet(url string) {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(url)
	check(err)
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	check(err)
	if resp.StatusCode != http.StatusOK {
		fail("status " + resp.Status)
	}
}

// printIPs lists the IPv4 addresses of every interface and the default route.
func printIPs() {
	ifaces, err := net.Interfaces()
	check(err)
	var out []string
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		check(err)
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				out = append(out, ifc.Name+" "+n.String())
			}
		}
	}
	sort.Strings(out)
	for _, l := range out {
		fmt.Println(l)
	}
	// /proc/net/route: Iface Destination Gateway ... (hex, little endian).
	data, err := os.ReadFile("/proc/net/route")
	check(err)
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		check(err)
		fmt.Printf("default via %d.%d.%d.%d\n", gw&0xff, gw>>8&0xff, gw>>16&0xff, gw>>24&0xff)
	}
}

// try attempts one privileged operation and returns its error.
func try(op string) error {
	switch op {
	case "mount":
		// The target must exist: otherwise the path lookup fails with
		// ENOENT before the kernel checks CAP_SYS_ADMIN.
		os.MkdirAll("/tmp", 0o1777)
		err := syscall.Mount("none", "/tmp", "tmpfs", 0, "")
		if err == nil {
			syscall.Unmount("/tmp", syscall.MNT_DETACH)
		}
		return err
	case "reboot":
		// LINUX_REBOOT_CMD_CAD_OFF only disables Ctrl-Alt-Del: harmless.
		return syscall.Reboot(syscall.LINUX_REBOOT_CMD_CAD_OFF)
	case "unshare":
		return syscall.Unshare(syscall.CLONE_NEWNS)
	case "keyctl":
		// KEYCTL_GET_KEYRING_ID (0) of the session keyring (-3).
		_, _, e := syscall.Syscall(syscall.SYS_KEYCTL, 0, ^uintptr(2), 0)
		if e != 0 {
			return e
		}
		return nil
	case "sethostname":
		h, _ := os.Hostname()
		return syscall.Sethostname([]byte(h))
	case "chown":
		return os.Lchown(self(), 1000, 1000)
	case "rawsocket":
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
		if err == nil {
			syscall.Close(fd)
		}
		return err
	default:
		fail("unknown operation " + strconv.Quote(op))
		return nil
	}
}

// errnoName returns "ok" for nil and the symbolic name of an errno.
func errnoName(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if e, ok := err.(*os.PathError); ok {
		err = e.Err
	} else if e, ok := err.(*os.LinkError); ok {
		err = e.Err
	} else if e, ok := err.(*os.SyscallError); ok {
		err = e.Err
	}
	if e, ok := err.(syscall.Errno); ok {
		errno = e
	} else {
		return "error " + err.Error()
	}
	names := map[syscall.Errno]string{
		syscall.EPERM: "EPERM", syscall.EACCES: "EACCES", syscall.EINVAL: "EINVAL",
		syscall.ENOSYS: "ENOSYS", syscall.ENOENT: "ENOENT", syscall.EBUSY: "EBUSY",
		syscall.ENOKEY: "ENOKEY", syscall.EROFS: "EROFS",
	}
	if n, ok := names[errno]; ok {
		return n
	}
	return fmt.Sprintf("errno %d", int(errno))
}

// unixWinsize returns the rows and columns of the terminal on fd.
func unixWinsize(fd int) ([2]uint16, error) {
	var ws [4]uint16 // struct winsize: rows, cols, xpixel, ypixel
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	if e != 0 {
		return [2]uint16{}, e
	}
	return [2]uint16{ws[0], ws[1]}, nil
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
