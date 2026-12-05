package firewall

import (
	"errors"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/types"
)

const testID = "3f9a1c2b7e10d4c5b6a7980112233445566778899aabbccddeeff00112233445"

func TestPortTagRoundTrip(t *testing.T) {
	for _, tag := range []portTag{
		{ID: testID, Protocol: "tcp", HostPort: 8080},
		{ID: "abc", Protocol: "udp", HostPort: 53},
		{ID: "x", Protocol: "tcp", HostPort: 65535},
	} {
		s := tag.String()
		if want := "gocker:" + tag.ID + ":" + tag.Protocol + ":"; !strings.HasPrefix(s, want) {
			t.Errorf("%+v.String() = %q, want prefix %q", tag, s, want)
		}
		got, ok := parsePortTag(s)
		if !ok || got != tag {
			t.Errorf("parsePortTag(%q) = %+v, %v; want %+v", s, got, ok, tag)
		}
	}
	if s := (portTag{ID: "abc", Protocol: "udp", HostPort: 53}).String(); s != "gocker:abc:udp:53" {
		t.Errorf("String() = %q, want gocker:abc:udp:53", s)
	}
}

func TestParsePortTagRejects(t *testing.T) {
	for _, s := range []string{
		"", baseTag, "gocker", "gocker:abc", "gocker:abc:tcp", "gocker:abc:tcp:80:1",
		"docker:abc:tcp:80", "gocker::tcp:80", "gocker:abc:sctp:80", "gocker:abc:tcp:0",
		"gocker:abc:tcp:65536", "gocker:abc:tcp:x", "gocker:base:tcp:80", "gocker:a/b:tcp:80",
	} {
		if got, ok := parsePortTag(s); ok {
			t.Errorf("parsePortTag(%q) = %+v, want rejected", s, got)
		}
	}
}

func TestUserData(t *testing.T) {
	tag := portTag{ID: testID, Protocol: "tcp", HostPort: 8080}.String()
	ud := encodeUserData(tag)
	// nft comment TLV: type 0, length including the NUL, string, NUL.
	if ud[0] != 0 || int(ud[1]) != len(tag)+1 || string(ud[2:len(ud)-1]) != tag || ud[len(ud)-1] != 0 {
		t.Errorf("encodeUserData(%q) = %q, want an nft comment TLV", tag, ud)
	}
	if got := decodeUserData(ud); got != tag {
		t.Errorf("decodeUserData(encodeUserData(%q)) = %q", tag, got)
	}
	if got := decodeUserData(encodeUserData(baseTag)); got != baseTag {
		t.Errorf("base tag round trip: got %q", got)
	}
	// Another TLV before the comment is skipped.
	if got := decodeUserData(append([]byte{1, 4, 0, 0, 0, 0}, encodeUserData(baseTag)...)); got != baseTag {
		t.Errorf("comment after another TLV: got %q", got)
	}
	// A bare tag (no TLV) is accepted.
	if got := decodeUserData([]byte(tag)); got != tag {
		t.Errorf("raw tag: got %q, want %q", got, tag)
	}
	// Malformed or foreign user data decodes to "" without panicking.
	for _, b := range [][]byte{nil, {}, {0}, {0, 200, 'a'}, {5, 1}, []byte("comment"), {1, 1, 'x'}} {
		if got := decodeUserData(b); got != "" {
			t.Errorf("decodeUserData(%q) = %q, want empty", b, got)
		}
	}
	// A foreign comment is returned as is and is not a gocker tag.
	if got := decodeUserData(encodeUserData("hello")); got != "hello" {
		t.Errorf("foreign comment: got %q", got)
	}
	// The longest tag still fits the one-byte TLV length.
	long := portTag{ID: strings.Repeat("a", maxIDLen), Protocol: "udp", HostPort: 65535}.String()
	if got := decodeUserData(encodeUserData(long)); got != long || len(long)+1 > 255 {
		t.Errorf("longest tag (%d bytes) does not round-trip: %q", len(long), got)
	}
}

func TestValidateID(t *testing.T) {
	for _, id := range []string{testID, "abc", "my-container_1.2"} {
		if err := validateID(id); err != nil {
			t.Errorf("validateID(%q) = %v", id, err)
		}
	}
	for _, id := range []string{"", "base", "a:b", "a b", "a/b", strings.Repeat("a", maxIDLen+1), "é"} {
		if err := validateID(id); err == nil {
			t.Errorf("validateID(%q) = nil, want an error", id)
		}
	}
}

func TestNormalizePorts(t *testing.T) {
	got, err := normalizePorts([]types.PortMapping{
		{HostPort: 1, ContainerPort: 2},
		{HostPort: 3, ContainerPort: 4, Protocol: "UDP"},
	})
	want := []types.PortMapping{
		{HostPort: 1, ContainerPort: 2, Protocol: "tcp"},
		{HostPort: 3, ContainerPort: 4, Protocol: "udp"},
	}
	if err != nil || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("normalizePorts = %+v, %v; want %+v", got, err, want)
	}
	for _, p := range []types.PortMapping{
		{HostPort: 0, ContainerPort: 80, Protocol: "tcp"},
		{HostPort: 80, ContainerPort: 0, Protocol: "tcp"},
		{HostPort: 80, ContainerPort: 80, Protocol: "sctp"},
	} {
		if _, err := normalizePorts([]types.PortMapping{p}); err == nil {
			t.Errorf("normalizePorts(%+v): want an error", p)
		}
	}
}

func TestFindConflict(t *testing.T) {
	other := "0123456789ab"
	tags := []string{
		baseTag,
		"",
		"unrelated comment",
		portTag{ID: other, Protocol: "tcp", HostPort: 8080}.String(),
		portTag{ID: other, Protocol: "tcp", HostPort: 8080}.String(), // output chain twin
		portTag{ID: other, Protocol: "udp", HostPort: 53}.String(),
		portTag{ID: testID, Protocol: "tcp", HostPort: 9090}.String(),
	}
	tcp := func(h uint16) types.PortMapping {
		return types.PortMapping{HostPort: h, ContainerPort: 80, Protocol: "tcp"}
	}
	udp := func(h uint16) types.PortMapping {
		return types.PortMapping{HostPort: h, ContainerPort: 80, Protocol: "udp"}
	}
	tests := []struct {
		name  string
		ports []types.PortMapping
		want  types.PortMapping
		taken bool
	}{
		{"free port", []types.PortMapping{tcp(8081)}, types.PortMapping{}, false},
		{"taken by another container", []types.PortMapping{tcp(8081), tcp(8080)}, tcp(8080), true},
		{"same port, other protocol", []types.PortMapping{udp(8080), tcp(53)}, types.PortMapping{}, false},
		{"udp taken", []types.PortMapping{udp(53)}, udp(53), true},
		{"own rules are no conflict", []types.PortMapping{tcp(9090)}, types.PortMapping{}, false},
		{"twice in one request", []types.PortMapping{tcp(7000), udp(7000), tcp(7000)}, tcp(7000), true},
	}
	for _, tt := range tests {
		got, taken := findConflict(testID, tt.ports, tags)
		if taken != tt.taken || got != tt.want {
			t.Errorf("%s: findConflict = %+v, %v; want %+v, %v", tt.name, got, taken, tt.want, tt.taken)
		}
	}
}

func TestAllocatedError(t *testing.T) {
	err := allocatedError(types.PortMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"})
	if !errors.Is(err, ErrPortAllocated) {
		t.Errorf("%v does not wrap ErrPortAllocated", err)
	}
	if want := "Bind for 0.0.0.0:8080 failed: port is already allocated"; err.Error() != want {
		t.Errorf("error %q, want %q", err, want)
	}
}
