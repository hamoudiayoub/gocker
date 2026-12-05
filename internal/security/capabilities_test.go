package security

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCapNamesTable(t *testing.T) {
	if len(capNames) != 41 || capNames[0] != "CAP_CHOWN" || capNames[40] != "CAP_CHECKPOINT_RESTORE" {
		t.Fatalf("capNames: %d names, [0] = %s, [40] = %s", len(capNames), capNames[0], capNames[len(capNames)-1])
	}
	seen := map[string]bool{}
	for i, n := range capNames {
		if !strings.HasPrefix(n, "CAP_") || seen[n] {
			t.Errorf("capNames[%d] = %q: bad or duplicate", i, n)
		}
		seen[n] = true
		if capByName[n] != i {
			t.Errorf("capByName[%s] = %d, want %d", n, capByName[n], i)
		}
	}
}

// Docker's 14 are 0xa80425fb, the CapBnd of `docker run alpine`.
func TestDefaultSet(t *testing.T) {
	if defaultSet != 0xa80425fb {
		t.Errorf("defaultSet = %#x, want 0xa80425fb", uint64(defaultSet))
	}
	if got := defaultSet.names(); len(got) != 14 || !slices.IsSorted(got) {
		t.Errorf("defaultSet.names() = %q", got)
	}
}

func TestParseCapability(t *testing.T) {
	for _, tt := range []struct {
		in, want string
	}{
		{"net_admin", "CAP_NET_ADMIN"},
		{"NET_ADMIN", "CAP_NET_ADMIN"},
		{"CAP_NET_ADMIN", "CAP_NET_ADMIN"},
		{"cap_net_admin", "CAP_NET_ADMIN"},
		{" Sys_Admin ", "CAP_SYS_ADMIN"},
		{"chown", "CAP_CHOWN"},
		{"checkpoint_restore", "CAP_CHECKPOINT_RESTORE"},
		{"all", "ALL"},
		{"ALL", "ALL"},
		{"All", "ALL"},
	} {
		got, err := ParseCapability(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseCapability(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"", "CAP_", "CAP_ALL", "net-admin", "NET_ADMIN2", "CAP_41", "foo"} {
		if got, err := ParseCapability(in); err == nil {
			t.Errorf("ParseCapability(%q) = %q, want an error", in, got)
		}
	}
}

func TestCapabilitySet(t *testing.T) {
	defaults := DefaultCapabilities
	without := func(drop ...string) []string {
		return slices.DeleteFunc(slices.Clone(defaults), func(c string) bool { return slices.Contains(drop, c) })
	}
	sorted := func(names ...string) []string {
		s := slices.Clone(names)
		slices.Sort(s)
		return s
	}
	all40 := sorted(capNames[:]...)
	tests := []struct {
		name       string
		add, drop  []string
		last       int
		want       []string
		wantErrSub string
	}{
		{name: "defaults", last: 40, want: sorted(defaults...)},
		{name: "add", add: []string{"NET_ADMIN", "sys_ptrace"}, last: 40,
			want: sorted(append(slices.Clone(defaults), "CAP_NET_ADMIN", "CAP_SYS_PTRACE")...)},
		{name: "add a default", add: []string{"CHOWN"}, last: 40, want: sorted(defaults...)},
		{name: "drop", drop: []string{"NET_RAW", "CAP_MKNOD"}, last: 40, want: sorted(without("CAP_NET_RAW", "CAP_MKNOD")...)},
		{name: "drop a non-default", drop: []string{"SYS_ADMIN"}, last: 40, want: sorted(defaults...)},
		{name: "add and drop the same: kept", add: []string{"NET_RAW"}, drop: []string{"NET_RAW"}, last: 40, want: sorted(defaults...)},
		{name: "drop ALL", drop: []string{"ALL"}, last: 40, want: []string{}},
		{name: "drop all, lower case", drop: []string{"all"}, last: 40, want: []string{}},
		{name: "drop ALL, add some", drop: []string{"ALL"}, add: []string{"CHOWN", "NET_BIND_SERVICE"}, last: 40,
			want: []string{"CAP_CHOWN", "CAP_NET_BIND_SERVICE"}},
		{name: "drop ALL and others", drop: []string{"NET_RAW", "ALL"}, add: []string{"NET_RAW"}, last: 40, want: []string{"CAP_NET_RAW"}},
		{name: "add ALL", add: []string{"ALL"}, last: 40, want: all40},
		{name: "add ALL, drop some", add: []string{"ALL"}, drop: []string{"SYS_ADMIN", "NET_RAW"}, last: 40,
			want: slices.DeleteFunc(slices.Clone(all40), func(c string) bool { return c == "CAP_SYS_ADMIN" || c == "CAP_NET_RAW" })},
		{name: "add ALL wins over drop ALL", add: []string{"ALL"}, drop: []string{"ALL"}, last: 40, want: all40},
		{name: "add ALL on an old kernel", add: []string{"ALL"}, last: 37, want: sorted(capNames[:38]...)},
		{name: "add ALL on a newer kernel: named only", add: []string{"ALL"}, last: 45, want: all40},
		{name: "add a capability the kernel lacks", add: []string{"BPF"}, last: 37, wantErrSub: "CAP_BPF is not supported"},
		{name: "drop a capability the kernel lacks", drop: []string{"BPF"}, last: 37, want: sorted(defaults...)},
		{name: "unknown in add", add: []string{"NOPE"}, last: 40, wantErrSub: `unknown capability "NOPE"`},
		{name: "unknown in drop", drop: []string{"CAP_NOPE"}, last: 40, wantErrSub: `unknown capability "CAP_NOPE"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := capabilitySet(tt.add, tt.drop, tt.last)
			if tt.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrSub) {
					t.Fatalf("err = %v, want one containing %q", err, tt.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.names(); !slices.Equal(got, tt.want) {
				t.Errorf("got %q\nwant %q", got, tt.want)
			}
		})
	}
}

// Capabilities normalises and sorts by name.
func TestCapabilities(t *testing.T) {
	got, err := Capabilities([]string{"net_admin"}, []string{"cap_mknod", "SETFCAP"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"CAP_AUDIT_WRITE", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
		"CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETPCAP",
		"CAP_SETUID", "CAP_SYS_CHROOT",
	}
	if !slices.Equal(got, want) {
		t.Errorf("Capabilities = %q\nwant %q", got, want)
	}
	if _, err := Capabilities([]string{"bogus"}, nil); err == nil {
		t.Error("Capabilities with an unknown name: want an error")
	}
}

func TestCapSetHelpers(t *testing.T) {
	if got := namedUpTo(40); got != 1<<41-1 {
		t.Errorf("namedUpTo(40) = %#x", uint64(got))
	}
	if got := namedUpTo(63); got != 1<<41-1 {
		t.Errorf("namedUpTo(63) = %#x, want only the named ones", uint64(got))
	}
	if got := namedUpTo(-1); got != 0 {
		t.Errorf("namedUpTo(-1) = %#x", uint64(got))
	}
	if got := (capBit(45) | capBit(0)).names(); !slices.Equal(got, []string{"CAP_45", "CAP_CHOWN"}) {
		t.Errorf("names with an unnamed capability = %q", got)
	}
	if capSet(0).has(64) || capSet(^uint64(0)).has(-1) {
		t.Error("has accepts numbers out of range")
	}
}

func TestReadLastCap(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		content string
		want    int
		ok      bool
	}{
		{"40\n", 40, true},
		{"37", 37, true},
		{"0\n", 0, true},
		{"64\n", 0, false},
		{"-1\n", 0, false},
		{"forty\n", 0, false},
		{"", 0, false},
	} {
		p := filepath.Join(dir, "cap_last_cap")
		if err := os.WriteFile(p, []byte(tt.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := readLastCap(p)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("readLastCap(%q) = %d, %v; want %d (ok %v)", tt.content, got, err, tt.want, tt.ok)
		}
	}
	if _, err := readLastCap(filepath.Join(dir, "missing")); err == nil {
		t.Error("readLastCap of a missing file: want an error")
	}
	if last := kernelLastCap(); last < 31 || last > maxCap {
		t.Errorf("kernelLastCap() = %d", last)
	}
}
