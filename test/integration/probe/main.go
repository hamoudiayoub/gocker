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
// Errors are printed to stderr with exit status 1. Build it with
// CGO_ENABLED=0 so that it needs nothing else in the rootfs.
package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: probe <pid|hostname|ls|ps|exit|env|echo-stderr|cat|pwd> [args...]")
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
	default:
		fail("unknown command " + strconv.Quote(cmd))
	}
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
