package network

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"github.com/hamoudiayoub/gocker/internal/lock"
)

const (
	ipamFile     = "ipam.json"
	ipamLockFile = "ipam.lock"
	// ipamCorrupt is where an unreadable ipam.json is moved aside.
	ipamCorrupt = ipamFile + ".corrupt"
)

// ipamState is the content of ipam.json.
type ipamState struct {
	Subnet string `json:"subnet"`
	// Last is the address allocated most recently: the next search starts
	// right after it (next-fit).
	Last string `json:"last,omitempty"`
	// Allocations maps a container ID to its address.
	Allocations map[string]string `json:"allocations"`
}

// ipRange is the allocatable part of a subnet, as host-order integers.
type ipRange struct {
	first, last uint32 // network+1 .. broadcast-1
	gateway     uint32
}

func ipToU32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

func u32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

// rangeOf returns the host addresses of an IPv4 subnet of at least 4
// addresses.
func rangeOf(subnet *net.IPNet, gateway net.IP) (ipRange, error) {
	ones, bits := subnet.Mask.Size()
	base, ok := ipToU32(subnet.IP)
	if !ok || bits != 32 || ones > 30 {
		return ipRange{}, fmt.Errorf("ipam: subnet %s: want an IPv4 subnet of /30 or larger", subnet)
	}
	gw, ok := ipToU32(gateway)
	if !ok || !subnet.Contains(gateway) {
		return ipRange{}, fmt.Errorf("ipam: gateway %s is not in subnet %s", gateway, subnet)
	}
	size := uint32(1) << (32 - ones)
	return ipRange{first: base + 1, last: base + size - 2, gateway: gw}, nil
}

// lockIPAM creates the state directory and takes the IPAM lock.
func (m *Manager) lockIPAM() (*lock.Lock, error) {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("ipam: create %s: %w", m.stateDir, err)
	}
	l, err := lock.Acquire(filepath.Join(m.stateDir, ipamLockFile))
	if err != nil {
		return nil, fmt.Errorf("ipam: %w", err)
	}
	return l, nil
}

// loadIPAM reads ipam.json; the caller holds the lock. A missing file is an
// empty state; a corrupt one is renamed to ipam.json.corrupt and replaced
// by an empty state.
func (m *Manager) loadIPAM() (*ipamState, error) {
	p := filepath.Join(m.stateDir, ipamFile)
	st := &ipamState{}
	data, err := os.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("ipam: read %s: %w", p, err)
	default:
		if jerr := json.Unmarshal(data, st); jerr != nil {
			if err := os.Rename(p, filepath.Join(m.stateDir, ipamCorrupt)); err != nil {
				return nil, fmt.Errorf("ipam: %s is corrupt (%v) and cannot be moved aside: %w", p, jerr, err)
			}
			st = &ipamState{}
		}
	}
	if st.Allocations == nil {
		st.Allocations = map[string]string{}
	}
	return st, nil
}

// saveIPAM writes ipam.json atomically; the caller holds the lock.
func (m *Manager) saveIPAM(st *ipamState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("ipam: encode: %w", err)
	}
	p := filepath.Join(m.stateDir, ipamFile)
	if err := writeFileAtomic(p, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("ipam: %w", err)
	}
	return nil
}

// allocate returns the address of container id, allocating the next free
// one of the subnet if id has none.
func (m *Manager) allocate(id string) (net.IP, error) {
	if id == "" {
		return nil, errors.New("ipam: empty container ID")
	}
	subnet, gateway := m.network()
	r, err := rangeOf(subnet, gateway)
	if err != nil {
		return nil, err
	}
	l, err := m.lockIPAM()
	if err != nil {
		return nil, err
	}
	defer l.Release()
	st, err := m.loadIPAM()
	if err != nil {
		return nil, err
	}

	used := make(map[uint32]bool, len(st.Allocations))
	for owner, s := range st.Allocations {
		n, ok := ipToU32(net.ParseIP(s))
		if !ok || n < r.first || n > r.last || n == r.gateway {
			// Not an address of this subnet: forget it and allocate again.
			if owner == id {
				delete(st.Allocations, id)
			}
			continue
		}
		if owner == id {
			return u32ToIP(n), nil
		}
		used[n] = true
	}

	start := r.first
	if n, ok := ipToU32(net.ParseIP(st.Last)); ok && n >= r.first && n < r.last {
		start = n + 1
	}
	span := r.last - r.first + 1
	for i := uint32(0); i < span; i++ {
		n := r.first + (start-r.first+i)%span
		if n == r.gateway || used[n] {
			continue
		}
		ip := u32ToIP(n)
		st.Subnet = subnet.String()
		st.Last = ip.String()
		st.Allocations[id] = ip.String()
		if err := m.saveIPAM(st); err != nil {
			return nil, err
		}
		return ip, nil
	}
	return nil, fmt.Errorf("ipam: no free address left in %s (%d allocated)", subnet, len(used))
}

// release frees the address of container id. Idempotent: an ID without an
// address, or a state directory that does not exist, is not an error.
func (m *Manager) release(id string) error {
	if _, err := os.Stat(m.stateDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	l, err := m.lockIPAM()
	if err != nil {
		return err
	}
	defer l.Release()
	st, err := m.loadIPAM()
	if err != nil {
		return err
	}
	if _, ok := st.Allocations[id]; !ok {
		return nil
	}
	delete(st.Allocations, id)
	return m.saveIPAM(st)
}

// writeFileAtomic replaces path with data: a temporary file in the same
// directory, synced and given perm, is renamed over it.
func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp, path, err)
	}
	return nil
}
