//go:build integration && linux

package integration

// Phase 6 chaos tests: gocker processes are killed with SIGKILL at random
// moments, then `rm -f` must release every host resource a container can
// hold: its cgroup, overlay mount, veth, IP address, nftables rules and
// processes. chLeaks checks all of them at once.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
)

// chIterations is the number of random kills per scenario.
const chIterations = 8

// chLeaks returns every host resource still held by one of ids.
func chLeaks(e *env, ids []string) []string {
	var leaks []string
	for _, id := range ids {
		if _, err := os.Stat(filepath.Join("/sys/fs/cgroup/gocker", id)); err == nil {
			leaks = append(leaks, "cgroup of "+id[:12])
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", "veth"+id[:7])); err == nil {
			leaks = append(leaks, "veth of "+id[:12])
		}
		if _, err := os.Stat(filepath.Join(e.root, "containers", id)); err == nil {
			leaks = append(leaks, "state directory of "+id[:12])
		}
	}
	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, e.root) {
				leaks = append(leaks, "mount: "+line)
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(e.root, "network", "ipam.json")); err == nil {
		var ipam struct {
			Allocations map[string]string `json:"allocations"`
		}
		if json.Unmarshal(data, &ipam) == nil {
			for id, ip := range ipam.Allocations {
				leaks = append(leaks, fmt.Sprintf("IP %s still allocated to %.12s", ip, id))
			}
		}
	}
	if conn, err := nftables.New(); err == nil {
		chains, _ := conn.ListChainsOfTableFamily(nftables.TableFamilyIPv4)
		for _, ch := range chains {
			if ch.Table == nil || ch.Table.Name != "gocker" {
				continue
			}
			rules, _ := conn.GetRules(ch.Table, ch)
			for _, r := range rules {
				for _, id := range ids {
					if bytes.Contains(r.UserData, []byte(id)) {
						leaks = append(leaks, fmt.Sprintf("nftables rule of %.12s in chain %s", id, ch.Name))
					}
				}
			}
		}
	}
	// Supervisors left behind ("gocker shim <id>" or a CLI still running).
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		cmdline := string(bytes.ReplaceAll(data, []byte{0}, []byte{' '}))
		if strings.Contains(cmdline, gockerBin) || strings.Contains(cmdline, e.root) {
			leaks = append(leaks, "process: "+cmdline)
		}
	}
	return leaks
}

// chRemoveAll removes every container of e with rm -f and returns their IDs.
func chRemoveAll(t *testing.T, e *env) []string {
	t.Helper()
	var ids []string
	entries, _ := os.ReadDir(filepath.Join(e.root, "containers"))
	for _, de := range entries {
		if de.IsDir() && len(de.Name()) == 64 {
			ids = append(ids, de.Name())
		}
	}
	for _, id := range ids {
		if r := e.gocker("", "rm", "-f", id); r.code != 0 {
			t.Errorf("rm -f after a kill must succeed\n%s", r)
		}
	}
	return ids
}

// chWaitNoLeaks waits a little for asynchronous teardown, then reports leaks.
func chWaitNoLeaks(t *testing.T, e *env, ids []string, context string) {
	t.Helper()
	var leaks []string
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if leaks = chLeaks(e, ids); len(leaks) == 0 || time.Now().After(deadline) {
			break
		}
	}
	for _, l := range leaks {
		t.Errorf("%s: leaked %s", context, l)
	}
}

// TestChaosKillShim kills the detached shim of a running bridge container
// with a published port at a random moment, then removes it.
func TestChaosKillShim(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	ref := reg.push("chaos/probe", "1", itImage{Layers: [][]itFile{probeLayer()}})
	e.mustRun("pull", ref)
	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))

	for i := 0; i < chIterations; i++ {
		r := e.mustRun("run", "-d", "-p", fmt.Sprintf("%d:8000", 19100+i), ref, "/probe", "listen", "8000")
		id := strings.TrimSpace(r.stdout)
		time.Sleep(time.Duration(rnd.Intn(400)) * time.Millisecond)

		var st struct {
			ShimPid int `json:"shimPid"`
		}
		if data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "state.json")); err == nil {
			json.Unmarshal(data, &st)
		}
		if st.ShimPid > 0 {
			syscall.Kill(st.ShimPid, syscall.SIGKILL)
		}
		ids := chRemoveAll(t, e)
		chWaitNoLeaks(t, e, ids, fmt.Sprintf("iteration %d (shim killed)", i))
	}
}

// TestChaosKillForegroundCLI kills a foreground `gocker run` (which plays
// the shim's role) at a random moment of its setup or run: before or after
// the cgroup, the overlay mount, the veth or the port rules exist.
func TestChaosKillForegroundCLI(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	ref := reg.push("chaos/probe", "1", itImage{Layers: [][]itFile{probeLayer()}})
	e.mustRun("pull", ref)
	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))

	for i := 0; i < chIterations; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
		cmd := exec.CommandContext(ctx, gockerBin, "run", "-p", fmt.Sprintf("%d:8000", 19200+i), ref, "/probe", "listen", "8000")
		cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		time.Sleep(time.Duration(rnd.Intn(600)) * time.Millisecond)
		cmd.Process.Kill()
		cmd.Wait()
		cancel()

		ids := chRemoveAll(t, e)
		chWaitNoLeaks(t, e, ids, fmt.Sprintf("iteration %d (CLI killed)", i))
	}
}
