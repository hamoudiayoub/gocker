package network

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// These tests only touch files in t.TempDir(): no link, address, route or
// sysctl is changed.

func testManager(t *testing.T, cidr, gateway string) *Manager {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "network"))
	if cidr != "" {
		_, subnet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		m.subnet, m.gateway = subnet, net.ParseIP(gateway).To4()
	}
	return m
}

func mustAllocate(t *testing.T, m *Manager, id string) string {
	t.Helper()
	ip, err := m.allocate(id)
	if err != nil {
		t.Fatalf("allocate(%s): %v", id, err)
	}
	return ip.String()
}

func readIPAM(t *testing.T, m *Manager) ipamState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(m.stateDir, ipamFile))
	if err != nil {
		t.Fatal(err)
	}
	var st ipamState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("ipam.json: %v\n%s", err, data)
	}
	return st
}

func TestIPAMDefaultSubnetSequence(t *testing.T) {
	m := testManager(t, "", "")
	for i, want := range []string{"10.88.0.2", "10.88.0.3", "10.88.0.4"} {
		if got := mustAllocate(t, m, fmt.Sprintf("c%d", i)); got != want {
			t.Errorf("allocation %d = %s, want %s (network and gateway skipped)", i, got, want)
		}
	}
	st := readIPAM(t, m)
	if st.Subnet != "10.88.0.0/16" || st.Last != "10.88.0.4" || len(st.Allocations) != 3 || st.Allocations["c1"] != "10.88.0.3" {
		t.Errorf("ipam.json = %+v", st)
	}
	fi, err := os.Stat(filepath.Join(m.stateDir, ipamFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("ipam.json mode = %v, want 0600", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if de.Name() != ipamFile && de.Name() != ipamLockFile {
			t.Errorf("unexpected file left in the state directory: %s", de.Name())
		}
	}
}

func TestIPAMAllocateIsIdempotent(t *testing.T) {
	m := testManager(t, "", "")
	a := mustAllocate(t, m, "a")
	mustAllocate(t, m, "b")
	if again := mustAllocate(t, m, "a"); again != a {
		t.Errorf("second allocate(a) = %s, want %s", again, a)
	}
	if st := readIPAM(t, m); len(st.Allocations) != 2 {
		t.Errorf("allocations = %v, want 2 entries", st.Allocations)
	}
}

func TestIPAMNextFit(t *testing.T) {
	m := testManager(t, "", "")
	a := mustAllocate(t, m, "a") // .2
	mustAllocate(t, m, "b")      // .3
	if err := m.release("a"); err != nil {
		t.Fatal(err)
	}
	if got := mustAllocate(t, m, "c"); got == a || got != "10.88.0.4" {
		t.Errorf("after releasing %s: allocate = %s, want 10.88.0.4 (no immediate reuse)", a, got)
	}
	for _, id := range []string{"b", "c"} {
		if err := m.release(id); err != nil {
			t.Fatal(err)
		}
	}
	if got := mustAllocate(t, m, "d"); got != "10.88.0.5" {
		t.Errorf("after releasing everything: allocate = %s, want 10.88.0.5", got)
	}
	if st := readIPAM(t, m); len(st.Allocations) != 1 || st.Allocations["d"] != "10.88.0.5" {
		t.Errorf("allocations = %v", st.Allocations)
	}
}

func TestIPAMExhaustionAndWrapAround(t *testing.T) {
	// /29: .0 network, .1 gateway, .7 broadcast: .2 to .6 are allocatable.
	m := testManager(t, "10.99.0.0/29", "10.99.0.1")
	for i := 2; i <= 6; i++ {
		if got, want := mustAllocate(t, m, fmt.Sprintf("c%d", i)), fmt.Sprintf("10.99.0.%d", i); got != want {
			t.Errorf("allocate = %s, want %s", got, want)
		}
	}
	_, err := m.allocate("extra")
	if err == nil || !strings.Contains(err.Error(), "no free address") {
		t.Fatalf("allocate on a full subnet: err = %v, want \"no free address\"", err)
	}
	if st := readIPAM(t, m); len(st.Allocations) != 5 {
		t.Errorf("a failed allocation changed ipam.json: %v", st.Allocations)
	}
	// The search wraps around to the only free address.
	if err := m.release("c4"); err != nil {
		t.Fatal(err)
	}
	if got := mustAllocate(t, m, "extra"); got != "10.99.0.4" {
		t.Errorf("allocate after a release = %s, want 10.99.0.4", got)
	}
	// Gateway in the middle of the range: never allocated.
	g := testManager(t, "10.99.0.0/30", "10.99.0.2")
	if got := mustAllocate(t, g, "x"); got != "10.99.0.1" {
		t.Errorf("/30 with gateway .2: allocate = %s, want 10.99.0.1", got)
	}
	if _, err := g.allocate("y"); err == nil {
		t.Errorf("/30 with gateway .2: second allocation succeeded")
	}
}

func TestIPAMConcurrent(t *testing.T) {
	m := testManager(t, "", "")
	const n = 100
	ips := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each goroutine uses its own Manager, like separate processes.
			ip, err := New(m.stateDir).allocate(fmt.Sprintf("c%03d", i))
			ips[i], errs[i] = ip.String(), err
		}()
	}
	wg.Wait()
	seen := map[string]int{}
	for i, ip := range ips {
		if errs[i] != nil {
			t.Fatalf("allocate c%03d: %v", i, errs[i])
		}
		if j, dup := seen[ip]; dup {
			t.Errorf("%s allocated to c%03d and c%03d", ip, j, i)
		}
		seen[ip] = i
		if ip == "10.88.0.0" || ip == "10.88.0.1" || ip == "10.88.255.255" || !strings.HasPrefix(ip, "10.88.") {
			t.Errorf("c%03d got %s", i, ip)
		}
	}
	st := readIPAM(t, m)
	if len(st.Allocations) != n {
		t.Errorf("ipam.json holds %d allocations, want %d", len(st.Allocations), n)
	}
	for i := range n {
		if id := fmt.Sprintf("c%03d", i); st.Allocations[id] != ips[i] {
			t.Errorf("ipam.json: %s = %q, want %q", id, st.Allocations[id], ips[i])
		}
	}

	// Concurrent releases leave an empty table.
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = New(m.stateDir).release(fmt.Sprintf("c%03d", i))
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("release c%03d: %v", i, err)
		}
	}
	if st := readIPAM(t, m); len(st.Allocations) != 0 {
		t.Errorf("after releasing everything: %v", st.Allocations)
	}
}

func TestIPAMReleaseIsIdempotent(t *testing.T) {
	// No state directory at all: nothing to release, nothing created.
	m := testManager(t, "", "")
	if err := m.release("ghost"); err != nil {
		t.Fatalf("release without a state directory: %v", err)
	}
	if _, err := os.Stat(m.stateDir); !os.IsNotExist(err) {
		t.Errorf("release created %s (%v)", m.stateDir, err)
	}
	mustAllocate(t, m, "a")
	for range 2 {
		if err := m.release("a"); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.release("never-allocated"); err != nil {
		t.Fatal(err)
	}
	if st := readIPAM(t, m); len(st.Allocations) != 0 {
		t.Errorf("allocations = %v", st.Allocations)
	}
}

func TestIPAMCorruptFile(t *testing.T) {
	m := testManager(t, "", "")
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	garbage := []byte("{not json")
	if err := os.WriteFile(filepath.Join(m.stateDir, ipamFile), garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustAllocate(t, m, "a"); got != "10.88.0.2" {
		t.Errorf("allocate over a corrupt file = %s, want 10.88.0.2", got)
	}
	saved, err := os.ReadFile(filepath.Join(m.stateDir, ipamCorrupt))
	if err != nil || string(saved) != string(garbage) {
		t.Errorf("corrupt file not kept aside: %q, %v", saved, err)
	}
	if st := readIPAM(t, m); st.Allocations["a"] != "10.88.0.2" {
		t.Errorf("ipam.json after recovery = %+v", st)
	}

	// Release over a corrupt file works too.
	if err := os.WriteFile(filepath.Join(m.stateDir, ipamFile), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.release("a"); err != nil {
		t.Errorf("release over a corrupt file: %v", err)
	}
}

func TestIPAMForeignAndInvalidEntries(t *testing.T) {
	m := testManager(t, "", "")
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// "null" allocations, an address outside the subnet for "a", garbage for
	// "b", and a "last" outside the subnet.
	data := `{"subnet":"10.88.0.0/16","last":"192.168.1.1","allocations":{"a":"192.168.0.9","b":"nope","c":"10.88.0.2"}}`
	if err := os.WriteFile(filepath.Join(m.stateDir, ipamFile), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustAllocate(t, m, "a"); got != "10.88.0.3" {
		t.Errorf("allocate(a) with a foreign stored address = %s, want 10.88.0.3", got)
	}
	if got := mustAllocate(t, m, "c"); got != "10.88.0.2" {
		t.Errorf("allocate(c) = %s, want its stored 10.88.0.2", got)
	}

	if err := os.WriteFile(filepath.Join(m.stateDir, ipamFile), []byte(`{"allocations":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustAllocate(t, m, "d"); got != "10.88.0.2" {
		t.Errorf("allocate with null allocations = %s", got)
	}
}

func TestIPAMRejectsBadInput(t *testing.T) {
	m := testManager(t, "", "")
	if _, err := m.allocate(""); err == nil {
		t.Error("allocate(\"\") succeeded")
	}
	for _, tt := range []struct{ cidr, gw string }{
		{"10.99.0.0/31", "10.99.0.1"}, // too small
		{"10.99.0.0/24", "10.98.0.1"}, // gateway outside
		{"fd00::/64", "fd00::1"},      // IPv6
	} {
		bad := testManager(t, tt.cidr, tt.gw)
		if tt.cidr == "fd00::/64" {
			bad.gateway = net.ParseIP(tt.gw)
		}
		if _, err := bad.allocate("x"); err == nil {
			t.Errorf("subnet %s gateway %s: allocate succeeded", tt.cidr, tt.gw)
		}
	}
}
