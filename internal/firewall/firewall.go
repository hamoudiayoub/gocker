// Package firewall programs the nftables rules of bridge networking through
// netlink (github.com/google/nftables; no iptables or nft binary needed), in
// one table "gocker" of family ip:
//
//	table ip gocker {
//	  chain prerouting  { type nat hook prerouting priority dstnat (-100)
//	    meta l4proto tcp th dport 8080 fib daddr type local dnat to 10.88.0.5:80  # gocker:<id>:tcp:8080
//	  }
//	  chain output      { type nat hook output priority -100
//	    meta l4proto tcp th dport 8080 fib daddr type local dnat to 10.88.0.5:80  # gocker:<id>:tcp:8080
//	  }
//	  chain postrouting { type nat hook postrouting priority srcnat (100)
//	    ip saddr 10.88.0.0/16 oifname != "gocker0" masquerade                    # gocker:base
//	    ip saddr 127.0.0.0/8 oifname "gocker0" masquerade                         # gocker:base
//	    ip saddr 10.88.0.0/16 ip daddr 10.88.0.0/16 ct status dnat masquerade     # gocker:base
//	  }
//	  chain input       { type filter hook input priority filter (0)
//	    iifname "gocker0" ip daddr 127.0.0.0/8 ct status & dnat == 0 drop         # gocker:base
//	  }
//	}
//
// The first masquerade rule gives containers the outside world. Published
// ports (-p hostPort:containerPort) are DNATed in prerouting (traffic from
// other hosts and from containers) and in output (traffic of the host
// itself), only for packets addressed to the host ("fib daddr type local"):
// traffic the host forwards elsewhere keeps its destination, so a container
// publishing port 80 does not capture every other container's HTTP.
//
// Localhost: a connection to 127.0.0.1:8080 is DNATed in output; the packet
// then leaves through gocker0 with source 127.0.0.1, which the kernel only
// routes with net.ipv4.conf.gocker0.route_localnet=1 (set by Setup), and the
// second masquerade rule rewrites that source to the bridge address so the
// container can answer. route_localnet would also let a container send
// packets to the host's 127.0.0.1 services; the input rule drops those
// unless they belong to a DNATed connection (the replies of a published
// port), like Kubernetes' fix for CVE-2020-8558.
//
// Hairpin: a container reaching a published port through a host address
// is DNATed back onto the bridge; the third masquerade rule makes the reply
// come back through the host, otherwise it would go straight to the client
// container with the wrong source address.
//
// Every rule carries a tag in its user data, encoded like an nft comment
// (TLV type 0, NUL-terminated) so `nft list ruleset` shows it: "gocker:base"
// for the rules above, "gocker:<id>:<proto>:<hostPort>" for published
// ports. Port conflicts are detected and Unpublish removes exactly one
// container's rules, even after a crash, by reading the tags alone, without
// parsing expressions. Every change is one netlink batch, which nftables
// applies atomically: a failure adds nothing.
//
// There is no filter forward chain: an accept verdict in this table cannot
// override a drop of another table on the same hook (e.g. Docker's
// iptables-nft FORWARD policy DROP), and without such a table forwarding
// is already accepted.
//
// Fallbacks: without fib (module nft_fib_ipv4), the DNAT rules match each
// IPv4 address the host has when Publish runs (narrower: an address added
// later is not covered). Without ct (module nft_ct), Setup adds neither the
// hairpin nor the input rule and leaves route_localnet off, so published
// ports are not reachable through 127.0.0.1 or from other containers through
// a host address.
//
// Changes are serialised by a flock on <root>/network/firewall.lock. The
// table is host-wide while the lock lives under GOCKER_ROOT: two state roots
// used at the same time are not serialised against each other.
//
// PHASE 4 CONTRACT — owned by the "firewall" track. internal/shim and
// internal/cli rely on the exported API below; keep these signatures.
package firewall

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// ErrPortAllocated is returned (wrapped) by Publish when another container
// already publishes the same host port and protocol.
var ErrPortAllocated = errors.New("port is already allocated")

// Manager manages the gocker nftables table.
type Manager struct {
	table string
}

// Default returns the manager of the "gocker" table.
func Default() *Manager { return &Manager{table: "gocker"} }

// Setup creates the table, its chains and the masquerade rules if missing,
// and enables route_localnet on the bridge (which must exist: call
// network.Manager.Setup first). Idempotent.
func (m *Manager) Setup() error { return m.setup() }

// Publish adds the DNAT rules forwarding each host port of ports to
// containerIP. It fails with ErrPortAllocated, adding nothing, if a host
// port/protocol is already published by another container.
//
// Publishing again for the same id replaces that container's rules. An
// empty ports is a no-op.
func (m *Manager) Publish(id, containerIP string, ports []types.PortMapping) error {
	return m.publish(id, containerIP, ports)
}

// Unpublish removes every rule of container id. Idempotent.
func (m *Manager) Unpublish(id string) error { return m.unpublish(id) }

// ParsePort parses a -p value: "hostPort:containerPort" with an optional
// "/tcp" or "/udp" suffix (default tcp), ports in 1..65535.
func ParsePort(spec string) (types.PortMapping, error) {
	invalid := func(format string, a ...any) (types.PortMapping, error) {
		return types.PortMapping{}, fmt.Errorf("invalid port mapping %q: %s", spec, fmt.Sprintf(format, a...))
	}
	s, proto := spec, "tcp"
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s, proto = s[:i], strings.ToLower(s[i+1:])
		switch proto {
		case "tcp", "udp":
		case "":
			return invalid("missing protocol after /")
		default:
			return invalid("unsupported protocol %q (want tcp or udp)", proto)
		}
	}
	parts := strings.Split(s, ":")
	switch {
	case len(parts) == 1:
		return invalid("want hostPort:containerPort")
	case len(parts) > 2 || strings.ContainsAny(parts[0], ".[]"):
		return invalid("publishing on a specific host IP is not supported, want hostPort:containerPort")
	}
	host, err := parsePortNumber(parts[0])
	if err != nil {
		return invalid("host port: %v", err)
	}
	container, err := parsePortNumber(parts[1])
	if err != nil {
		return invalid("container port: %v", err)
	}
	return types.PortMapping{HostPort: host, ContainerPort: container, Protocol: proto}, nil
}

// parsePortNumber parses one decimal port in 1..65535.
func parsePortNumber(s string) (uint16, error) {
	switch {
	case s == "":
		return 0, errors.New("missing")
	case strings.Contains(s, "-"):
		return 0, fmt.Errorf("%q: port ranges are not supported", s)
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a port number (1-65535)", s)
	}
	return uint16(n), nil
}

// FormatPorts renders mappings like Docker's ps PORTS column:
// "0.0.0.0:8080->80/tcp, 0.0.0.0:5353->53/udp".
func FormatPorts(ports []types.PortMapping) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		parts[i] = fmt.Sprintf("0.0.0.0:%d->%d/%s", p.HostPort, p.ContainerPort, proto)
	}
	return strings.Join(parts, ", ")
}
