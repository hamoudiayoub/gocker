package firewall

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// baseTag marks the rules Setup owns.
const baseTag = "gocker:base"

// maxIDLen bounds container IDs so that a tag fits in an nft comment
// (at most 255 bytes with its NUL).
const maxIDLen = 128

// udataComment is the TLV type nft uses for a rule comment
// (NFTNL_UDATA_RULE_COMMENT).
const udataComment = 0

// portTag identifies the rules publishing one host port of one container:
// "gocker:<id>:<proto>:<hostPort>".
type portTag struct {
	ID       string
	Protocol string
	HostPort uint16
}

func (t portTag) String() string {
	return fmt.Sprintf("gocker:%s:%s:%d", t.ID, t.Protocol, t.HostPort)
}

// parsePortTag parses a portTag; ok is false for anything else, the base
// tag included.
func parsePortTag(s string) (t portTag, ok bool) {
	f := strings.Split(s, ":")
	if len(f) != 4 || f[0] != "gocker" || validateID(f[1]) != nil || (f[2] != "tcp" && f[2] != "udp") {
		return portTag{}, false
	}
	n, err := strconv.ParseUint(f[3], 10, 16)
	if err != nil || n == 0 {
		return portTag{}, false
	}
	return portTag{ID: f[1], Protocol: f[2], HostPort: uint16(n)}, true
}

// encodeUserData stores tag as an nft comment.
func encodeUserData(tag string) []byte {
	b := make([]byte, 0, len(tag)+3)
	b = append(b, udataComment, byte(len(tag)+1))
	b = append(b, tag...)
	return append(b, 0)
}

// decodeUserData returns the tag of a rule's user data: its nft comment, or
// the raw bytes when they are a bare "gocker:" string. It returns "" for
// anything else and never panics on malformed input.
func decodeUserData(b []byte) string {
	for rest := b; len(rest) >= 2; {
		typ, n := rest[0], int(rest[1])
		if 2+n > len(rest) {
			break
		}
		if typ == udataComment {
			return strings.TrimSuffix(string(rest[2:2+n]), "\x00")
		}
		rest = rest[2+n:]
	}
	if s := string(b); strings.HasPrefix(s, "gocker:") {
		return s
	}
	return ""
}

// validateID checks that id can be embedded in a tag.
func validateID(id string) error {
	if id == "" || len(id) > maxIDLen || id == "base" {
		return fmt.Errorf("firewall: invalid container ID %q", id)
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return fmt.Errorf("firewall: invalid container ID %q", id)
		}
	}
	return nil
}

// normalizePorts validates ports and returns a copy with lower-case
// protocols, "tcp" when empty.
func normalizePorts(ports []types.PortMapping) ([]types.PortMapping, error) {
	out := make([]types.PortMapping, len(ports))
	for i, p := range ports {
		p.Protocol = strings.ToLower(p.Protocol)
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return nil, fmt.Errorf("firewall: unsupported protocol %q (want tcp or udp)", p.Protocol)
		}
		if p.HostPort == 0 || p.ContainerPort == 0 {
			return nil, fmt.Errorf("firewall: invalid port mapping %d:%d/%s", p.HostPort, p.ContainerPort, p.Protocol)
		}
		out[i] = p
	}
	return out, nil
}

// findConflict returns the first mapping of ports (normalized) whose host
// port and protocol is already taken: by a rule tagged for another
// container among tags, or by an earlier mapping of ports itself.
func findConflict(id string, ports []types.PortMapping, tags []string) (types.PortMapping, bool) {
	type key struct {
		proto string
		port  uint16
	}
	taken := make(map[key]bool)
	for _, s := range tags {
		if t, ok := parsePortTag(s); ok && t.ID != id {
			taken[key{t.Protocol, t.HostPort}] = true
		}
	}
	for _, p := range ports {
		k := key{p.Protocol, p.HostPort}
		if taken[k] {
			return p, true
		}
		taken[k] = true
	}
	return types.PortMapping{}, false
}

// allocatedError is Docker's message for a host port already in use.
func allocatedError(p types.PortMapping) error {
	return fmt.Errorf("Bind for 0.0.0.0:%d failed: %w", p.HostPort, ErrPortAllocated)
}
