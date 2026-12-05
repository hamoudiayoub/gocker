package firewall

import (
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestParsePort(t *testing.T) {
	tests := []struct {
		spec string
		want types.PortMapping
	}{
		{"8080:80", types.PortMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
		{"8080:80/tcp", types.PortMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
		{"53:53/udp", types.PortMapping{HostPort: 53, ContainerPort: 53, Protocol: "udp"}},
		{"5353:53/UDP", types.PortMapping{HostPort: 5353, ContainerPort: 53, Protocol: "udp"}},
		{"1:65535", types.PortMapping{HostPort: 1, ContainerPort: 65535, Protocol: "tcp"}},
		{"65535:1/tcp", types.PortMapping{HostPort: 65535, ContainerPort: 1, Protocol: "tcp"}},
	}
	for _, tt := range tests {
		got, err := ParsePort(tt.spec)
		if err != nil || got != tt.want {
			t.Errorf("ParsePort(%q) = %+v, %v; want %+v", tt.spec, got, err, tt.want)
		}
	}
}

func TestParsePortErrors(t *testing.T) {
	tests := []struct {
		spec string
		want string // substring of the error
	}{
		{"", "want hostPort:containerPort"},
		{"80", "want hostPort:containerPort"},
		{"80/tcp", "want hostPort:containerPort"},
		{"8080:", "container port: missing"},
		{":80", "host port: missing"},
		{"0:80", "not a port number"},
		{"8080:0", "not a port number"},
		{"65536:80", "not a port number"},
		{"8080:70000", "not a port number"},
		{"-1:80", "port ranges are not supported"},
		{"8080-8081:80-81", "port ranges are not supported"},
		{"8080:80-81", "port ranges are not supported"},
		{"abc:80", "not a port number"},
		{"+80:80", "not a port number"},
		{" 80:80", "not a port number"},
		{"127.0.0.1:8080:80", "specific host IP"},
		{"127.0.0.1::80", "specific host IP"},
		{"0.0.0.0:80", "specific host IP"},
		{"[::1]:8080:80", "specific host IP"},
		{"8080:80/sctp", `unsupported protocol "sctp"`},
		{"8080:80/", "missing protocol"},
		{"8080:80/tcp/udp", "not a port number"},
	}
	for _, tt := range tests {
		got, err := ParsePort(tt.spec)
		if err == nil {
			t.Errorf("ParsePort(%q) = %+v, want an error containing %q", tt.spec, got, tt.want)
			continue
		}
		if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), tt.spec) {
			t.Errorf("ParsePort(%q) error %q: want it to name the spec and contain %q", tt.spec, err, tt.want)
		}
	}
}

func TestFormatPorts(t *testing.T) {
	tests := []struct {
		ports []types.PortMapping
		want  string
	}{
		{nil, ""},
		{[]types.PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}, "0.0.0.0:8080->80/tcp"},
		{[]types.PortMapping{{HostPort: 8080, ContainerPort: 80}}, "0.0.0.0:8080->80/tcp"},
		{
			[]types.PortMapping{
				{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
				{HostPort: 53, ContainerPort: 53, Protocol: "udp"},
				{HostPort: 1, ContainerPort: 2, Protocol: "tcp"},
			},
			"0.0.0.0:8080->80/tcp, 0.0.0.0:53->53/udp, 0.0.0.0:1->2/tcp",
		},
	}
	for _, tt := range tests {
		if got := FormatPorts(tt.ports); got != tt.want {
			t.Errorf("FormatPorts(%+v) = %q, want %q", tt.ports, got, tt.want)
		}
	}
}

func TestParseFormatRoundTrip(t *testing.T) {
	for _, spec := range []string{"8080:80/tcp", "53:53/udp"} {
		p, err := ParsePort(spec)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := FormatPorts([]types.PortMapping{p}), "0.0.0.0:"+strings.Replace(spec, ":", "->", 1); got != want {
			t.Errorf("FormatPorts(ParsePort(%q)) = %q, want %q", spec, got, want)
		}
	}
}
