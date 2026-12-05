// Package network implements bridge networking with netlink (no `ip`
// binary): the gocker0 bridge (10.88.0.1/16), IP address management in
// <root>/network/ipam.json under flock, one veth pair per container (host
// side "veth<first 7 chars of the ID>" on the bridge, container side moved
// into the container's network namespace and renamed eth0), and the files
// bind-mounted on the container's /etc/hosts, /etc/hostname and
// /etc/resolv.conf.
//
// NAT and published ports are internal/firewall's job.
//
// # Address management
//
// ipam.json is rewritten atomically (temp file + rename) under an flock on
// <stateDir>/ipam.lock:
//
//	{
//	  "subnet": "10.88.0.0/16",
//	  "last": "10.88.0.7",
//	  "allocations": {"<container ID>": "10.88.0.7", ...}
//	}
//
// Allocation is next-fit: the search starts after "last" and wraps around,
// so an address just released is not handed out again at once (stale ARP
// entries and connections of the previous owner die first). The network
// address, the gateway and the broadcast address are never allocated. A
// missing file means no allocation; a corrupt one is moved aside to
// ipam.json.corrupt and allocation starts afresh.
//
// The bridge and the subnet are host-wide while ipam.json lives under
// GOCKER_ROOT: two state roots used at the same time (tests) may hand out
// the same address.
//
// # Host side of a container
//
// Host veth "veth" + ID[:7] (11 characters), alias "gocker:<full ID>" so
// that Detach never deletes the veth of another container sharing the ID
// prefix, bridge port with hairpin mode on. Container side: created as
// "ceth" + ID[:7] in the host namespace, moved into the container's network
// namespace, renamed eth0, MAC 02:42:<IPv4 bytes> like Docker, <ip>/16, up,
// default route via the gateway; lo is brought up too.
//
// # /etc files (WriteEtcFiles)
//
//   - hostname: "<hostname>\n" in every mode.
//   - hosts, bridge: the loopback entries ("127.0.0.1\tlocalhost" and
//     "::1\tlocalhost ip6-localhost ip6-loopback") then "<ip>\t<hostname>".
//   - hosts, none: the loopback entries only, like Docker: the container has
//     no address to map its hostname to.
//   - hosts, host: a copy of the host's /etc/hosts.
//   - resolv.conf, bridge and none: the host's nameserver, search, domain and
//     options lines; loopback nameservers (127.0.0.0/8, ::1, 0.0.0.0, e.g.
//     systemd-resolved's 127.0.0.53) are dropped because they do not answer
//     from another network namespace, and so are IPv6 nameservers (the bridge
//     network is IPv4 only, like Docker without --ipv6). With no nameserver
//     left, 8.8.8.8 and 1.1.1.1 are used.
//   - resolv.conf, host: a copy of the host's file (the fallback nameservers
//     if it does not exist).
//
// PHASE 4 CONTRACT — owned by the "network" track. internal/shim relies on
// the exported API below; keep these signatures.
package network

import (
	"fmt"
	"net"

	"github.com/hamoudiayoub/gocker/internal/paths"
)

// Manager manages the bridge network. Its state (ipam.json and its lock)
// lives in stateDir.
type Manager struct {
	stateDir string
	// subnet and gateway default to paths.Subnet and paths.Gateway; unit
	// tests shrink the subnet to exercise exhaustion.
	subnet  *net.IPNet
	gateway net.IP
}

// New returns a manager keeping its state in stateDir (normally paths.NetworkDir()).
func New(stateDir string) *Manager { return &Manager{stateDir: stateDir} }

// Default returns the manager for paths.NetworkDir().
func Default() *Manager { return New(paths.NetworkDir()) }

// network returns the subnet and gateway of m.
func (m *Manager) network() (*net.IPNet, net.IP) {
	if m.subnet != nil && m.gateway != nil {
		return m.subnet, m.gateway
	}
	_, subnet, err := net.ParseCIDR(paths.Subnet)
	if err != nil {
		panic(fmt.Sprintf("network: invalid paths.Subnet %q: %v", paths.Subnet, err))
	}
	gw := net.ParseIP(paths.Gateway).To4()
	if gw == nil {
		panic(fmt.Sprintf("network: invalid paths.Gateway %q", paths.Gateway))
	}
	return subnet, gw
}

// EtcFiles describes the files written for a container's /etc.
type EtcFiles struct {
	// Hostname of the container.
	Hostname string
	// NetworkMode is types.NetworkBridge, NetworkNone or NetworkHost.
	NetworkMode string
	// IP is the container's bridge address (bridge mode only).
	IP string
}

const (
	// vethIDLen is how many characters of the container ID name its veths.
	vethIDLen = 7
	// containerIfName is the name of the container side of the veth pair.
	containerIfName = "eth0"
	// aliasPrefix starts the alias of a host veth, followed by the full ID.
	aliasPrefix = "gocker:"
)

// vethIDPrefix checks that id can name a veth pair and returns its first
// vethIDLen characters.
func vethIDPrefix(id string) (string, error) {
	if len(id) < vethIDLen {
		return "", fmt.Errorf("container ID %q is shorter than %d characters", id, vethIDLen)
	}
	p := id[:vethIDLen]
	for _, c := range p {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return "", fmt.Errorf("container ID %q: only letters and digits may name a network interface", id)
		}
	}
	return p, nil
}

// hostVethName is the host side of container id's veth pair: "veth" +
// id[:7], 11 characters (IFNAMSIZ allows 15).
func hostVethName(id string) (string, error) {
	p, err := vethIDPrefix(id)
	if err != nil {
		return "", err
	}
	return "veth" + p, nil
}

// peerTmpName is the name of the container side of the pair between its
// creation in the host namespace and its renaming to eth0. Its prefix never
// collides with a host veth name.
func peerTmpName(id string) (string, error) {
	p, err := vethIDPrefix(id)
	if err != nil {
		return "", err
	}
	return "ceth" + p, nil
}

// vethAlias is the alias of container id's host veth.
func vethAlias(id string) string { return aliasPrefix + id }

// macFor derives a MAC address from an IPv4 address like Docker:
// 02:42:a:b:c:d, locally administered and unicast.
func macFor(ip net.IP) net.HardwareAddr {
	v4 := ip.To4()
	if v4 == nil {
		return nil
	}
	return net.HardwareAddr{0x02, 0x42, v4[0], v4[1], v4[2], v4[3]}
}

// short returns the 12-character form of a container ID for messages.
func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
