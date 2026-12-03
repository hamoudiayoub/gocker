package cgroups

import (
	"strings"
	"testing"
)

func TestParseMemory(t *testing.T) {
	tests := []struct {
		in   string
		want int64
		err  string // substring of the error; "" means success
	}{
		{"6291456", 6 << 20, ""},
		{"6291456b", 6 << 20, ""},
		{"6291456B", 6 << 20, ""},
		{"6144k", 6 << 20, ""},
		{"6144KB", 6 << 20, ""},
		{"256m", 256 << 20, ""},
		{"256M", 256 << 20, ""},
		{"256mb", 256 << 20, ""},
		{"1g", 1 << 30, ""},
		{"1G", 1 << 30, ""},
		{"2gb", 2 << 30, ""},
		{"1.5g", 3 << 29, ""},
		{"6.5m", 13 << 19, ""},
		{" 64m ", 64 << 20, ""},
		{"0", 0, ""}, // unlimited, like Docker
		{"0m", 0, ""},
		{"8589934591g", 8589934591 << 30, ""},

		{"", 0, "empty"},
		{"   ", 0, "empty"},
		{"-1", 0, "negative"},
		{"-256m", 0, "negative"},
		{"1024", 0, "minimum memory limit allowed is 6MB"},
		{"1024b", 0, "minimum memory limit allowed is 6MB"},
		{"512k", 0, "minimum memory limit allowed is 6MB"},
		{"5m", 0, "minimum memory limit allowed is 6MB"},
		{"6291455", 0, "minimum memory limit allowed is 6MB"},
		{"256x", 0, "unknown unit"},
		{"1t", 0, "unknown unit"},
		{"1mib", 0, "unknown unit"},
		{"m", 0, "want a number"},
		{"1.g", 0, "want a number"},
		{"1e9", 0, "want a number"},
		{"0x10m", 0, "want a number"},
		{"1 g", 0, "want a number"},
		{"+1g", 0, "want a number"},
		{"8589934592g", 0, "too large"},
		{"9223372036854775808", 0, "too large"},
		{"99999999999999999999999999g", 0, "too large"},
	}
	for _, tt := range tests {
		got, err := ParseMemory(tt.in)
		if tt.err == "" {
			if err != nil || got != tt.want {
				t.Errorf("ParseMemory(%q) = %d, %v; want %d", tt.in, got, err, tt.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("ParseMemory(%q) = %d, %v; want an error containing %q", tt.in, got, err, tt.err)
		}
	}
}

func TestParseCPUs(t *testing.T) {
	tests := []struct {
		in   string
		want int64
		err  string
	}{
		{"0.5", 500000000, ""},
		{".5", 500000000, ""},
		{"1", 1000000000, ""},
		{"1.", 1000000000, ""},
		{"2", 2000000000, ""},
		{"1.25", 1250000000, ""},
		{"0.01", 10000000, ""},
		{"0.000000001", 1, ""},
		{"0.0000000016", 2, ""}, // rounded
		{"0.33333333333", 333333333, ""},
		{" 3 ", 3000000000, ""},
		{"128", 128000000000, ""}, // not compared with runtime.NumCPU()

		{"", 0, "decimal number"},
		{"0", 0, "greater than 0"},
		{"0.0", 0, "greater than 0"},
		{"-1", 0, "greater than 0"},
		{"-0.5", 0, "greater than 0"},
		{"NaN", 0, "decimal number"},
		{"Inf", 0, "decimal number"},
		{"+Inf", 0, "decimal number"},
		{"1e3", 0, "decimal number"},
		{"0x1", 0, "decimal number"},
		{"one", 0, "decimal number"},
		{"1,5", 0, "decimal number"},
		{"0.0000000001", 0, "too small"},
		{"9223372037", 0, "too large"},
	}
	for _, tt := range tests {
		got, err := ParseCPUs(tt.in)
		if tt.err == "" {
			if err != nil || got != tt.want {
				t.Errorf("ParseCPUs(%q) = %d, %v; want %d", tt.in, got, err, tt.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("ParseCPUs(%q) = %d, %v; want an error containing %q", tt.in, got, err, tt.err)
		}
	}
}

func TestPaths(t *testing.T) {
	m := New("/sys/fs/cgroup/gocker")
	if m.Root() != "/sys/fs/cgroup/gocker" {
		t.Errorf("Root() = %q", m.Root())
	}
	if got := Default().Root(); got != "/sys/fs/cgroup/gocker" {
		t.Errorf("Default().Root() = %q", got)
	}
	if got, want := m.Path("abc"), "/sys/fs/cgroup/gocker/abc"; strings.ReplaceAll(got, `\`, "/") != want {
		t.Errorf("Path(abc) = %q, want %q", got, want)
	}
}
