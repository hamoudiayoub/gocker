package network

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/hamoudiayoub/gocker/internal/paths"
)

// These tests only query netlink (no link, address, route or sysctl is
// changed). The ID prefix "zzzzzzz" cannot name a Docker or Gocker veth
// (both use hex), so no real interface is ever matched.
const absentID = "zzzzzzzqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"

func TestIsLinkNotFound(t *testing.T) {
	_, err := netlink.LinkByName("gkt-nonexistnt")
	if err == nil {
		t.Skip("an interface called gkt-nonexistnt exists")
	}
	if !isLinkNotFound(err) {
		t.Errorf("LinkByName of a missing link: %v (%T) is not recognised as not found", err, err)
	}
	if isLinkNotFound(nil) || isLinkNotFound(os.ErrNotExist) {
		t.Error("isLinkNotFound accepts unrelated errors")
	}
	if _, err := netlink.LinkByName("lo"); err != nil {
		t.Errorf("LinkByName(lo): %v", err)
	}
}

// Detach is called by every container cleanup, whatever the network mode:
// without a veth or a state directory it must succeed and create nothing.
func TestDetachNothingToDo(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "network"))
	for range 2 {
		if err := m.Detach(absentID); err != nil {
			t.Fatalf("Detach: %v", err)
		}
	}
	if _, err := os.Stat(m.stateDir); !os.IsNotExist(err) {
		t.Errorf("Detach created %s (%v)", m.stateDir, err)
	}

	// With an allocation, Detach releases it.
	if _, err := m.allocate(absentID); err != nil {
		t.Fatal(err)
	}
	if err := m.Detach(absentID); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(m.stateDir, ipamFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), absentID) {
		t.Errorf("ipam.json still holds the ID after Detach:\n%s", data)
	}

	if err := m.Detach("short"); err == nil {
		t.Error("Detach of an invalid ID succeeded")
	}
}

// Attach must refuse a process sharing the caller's network namespace
// before touching anything (here: the test itself).
func TestAttachRefusesOwnNetns(t *testing.T) {
	if _, err := os.Stat(filepath.Join("/sys/class/net", paths.BridgeName)); err == nil {
		// Should the guard fail, nothing must be able to proceed.
		t.Skipf("%s exists on this host", paths.BridgeName)
	}
	m := New(filepath.Join(t.TempDir(), "network"))
	_, err := m.Attach(absentID, os.Getpid())
	if err == nil || !strings.Contains(err.Error(), "shares the host network namespace") {
		t.Fatalf("Attach(own pid) = %v, want a refusal", err)
	}
	if _, err := os.Stat(m.stateDir); !os.IsNotExist(err) {
		t.Errorf("a refused Attach touched the state directory (%v)", err)
	}
	for _, name := range []string{"vethzzzzzzz", "cethzzzzzzz"} {
		if _, err := netlink.LinkByName(name); err == nil {
			t.Errorf("a refused Attach created %s", name)
		}
	}
	if _, err := m.Attach(absentID, 0); err == nil {
		t.Error("Attach with pid 0 succeeded")
	}
	if _, err := m.Attach("bad", 1); err == nil {
		t.Error("Attach with an invalid ID succeeded")
	}
}
