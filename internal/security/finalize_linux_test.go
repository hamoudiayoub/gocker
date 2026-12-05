package security

// Step order of Finalize and FinalizeInit with fake system calls: nothing
// here changes the test process.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// recorder logs the calls of fake ops. Consecutive bounding set drops are
// merged into one "bounding" step; the dropped capabilities are kept apart.
type recorder struct {
	steps   []string
	dropped capSet
	failAt  string // step name whose call fails
}

var errFake = errors.New("fake failure")

func (r *recorder) step(name string) error {
	if len(r.steps) == 0 || r.steps[len(r.steps)-1] != name || name != "bounding" {
		r.steps = append(r.steps, name)
	}
	if strings.HasPrefix(name, r.failAt) && r.failAt != "" {
		return errFake
	}
	return nil
}

func (r *recorder) ops(last int) ops {
	return ops{
		lastCap:     func() int { return last },
		nonDumpable: func() error { return r.step("dumpable") },
		dropBounding: func(c int) error {
			if r.dropped.has(c) {
				return fmt.Errorf("%s dropped twice", capName(c))
			}
			r.dropped |= capBit(c)
			return r.step("bounding")
		},
		clearAmbient: func() error { return r.step("ambient") },
		noNewPrivs:   func() error { return r.step("nnp") },
		loadFilter: func(prog []unix.SockFilter) error {
			if len(prog) == 0 {
				return errors.New("empty filter")
			}
			return r.step("seccomp")
		},
		switchUser: func(u user.User) error { return r.step(fmt.Sprintf("user %d:%d %v", u.UID, u.GID, u.Groups)) },
		capset: func(eff, perm, inh capSet) error {
			return r.step(fmt.Sprintf("capset eff=%x perm=%x inh=%x", uint64(eff), uint64(perm), uint64(inh)))
		},
	}
}

var (
	rootUser  = user.User{UID: 0, GID: 0, Groups: []int{0}, Home: "/root"}
	aliceUser = user.User{UID: 1000, GID: 1000, Groups: []int{1000, 50}, Home: "/home/alice", Name: "alice"}
)

func TestFinalizeOrder(t *testing.T) {
	all := namedUpTo(40)
	tests := []struct {
		name        string
		cfg         types.ContainerConfig
		u           user.User
		last        int
		wantSteps   []string
		wantDropped capSet
	}{
		{
			name: "defaults as root", u: rootUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=a80425fb perm=a80425fb inh=0"},
			wantDropped: all &^ defaultSet,
		},
		{
			name: "defaults as another user", u: aliceUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 1000:1000 [1000 50]", "capset eff=0 perm=0 inh=0"},
			wantDropped: all &^ defaultSet,
		},
		{
			// The filter still goes in before the user switch: without
			// no_new_privs, it needs CAP_SYS_ADMIN.
			name: "allow new privileges", cfg: types.ContainerConfig{AllowNewPrivileges: true}, u: aliceUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "seccomp", "user 1000:1000 [1000 50]", "capset eff=0 perm=0 inh=0"},
			wantDropped: all &^ defaultSet,
		},
		{
			name: "unconfined", cfg: types.ContainerConfig{Seccomp: "unconfined"}, u: rootUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "nnp", "user 0:0 [0]", "capset eff=a80425fb perm=a80425fb inh=0"},
			wantDropped: all &^ defaultSet,
		},
		{
			name: "cap-add SYS_ADMIN", cfg: types.ContainerConfig{CapAdd: []string{"SYS_ADMIN"}}, u: rootUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=a82425fb perm=a82425fb inh=0"},
			wantDropped: all &^ defaultSet &^ capBit(21),
		},
		{
			name: "cap-drop ALL as root", cfg: types.ContainerConfig{CapDrop: []string{"ALL"}}, u: rootUser, last: 40,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=0 perm=0 inh=0"},
			wantDropped: all,
		},
		{
			name: "cap-add ALL", cfg: types.ContainerConfig{CapAdd: []string{"ALL"}}, u: rootUser, last: 40,
			wantSteps: []string{"ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=1ffffffffff perm=1ffffffffff inh=0"},
		},
		{
			// Older kernel: nothing above its last capability to drop.
			name: "kernel with 38 capabilities", u: rootUser, last: 37,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=a80425fb perm=a80425fb inh=0"},
			wantDropped: namedUpTo(37) &^ defaultSet,
		},
		{
			// Newer kernel: its unnamed capabilities are dropped too.
			name: "kernel with 46 capabilities", u: rootUser, last: 45,
			wantSteps:   []string{"bounding", "ambient", "nnp", "seccomp", "user 0:0 [0]", "capset eff=a80425fb perm=a80425fb inh=0"},
			wantDropped: (capSet(1)<<46 - 1) &^ defaultSet,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &recorder{}
			if err := finalizeWith(&tt.cfg, tt.u, r.ops(tt.last)); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.steps, tt.wantSteps) {
				t.Errorf("steps:\n%q\nwant:\n%q", r.steps, tt.wantSteps)
			}
			if r.dropped != tt.wantDropped {
				t.Errorf("dropped from the bounding set %q, want %q", r.dropped.names(), tt.wantDropped.names())
			}
		})
	}
}

func TestFinalizeInitOrder(t *testing.T) {
	keep := capBit(capSetgid) | capBit(capSetuid) | capBit(capKill)
	tests := []struct {
		name      string
		cfg       types.ContainerConfig
		wantSteps []string
	}{
		{
			// The defaults already hold what init keeps.
			name:      "defaults",
			wantSteps: []string{"dumpable", "bounding", "ambient", "nnp", "seccomp", "capset eff=a80425fb perm=a80425fb inh=0"},
		},
		{
			name:      "cap-drop ALL: init keeps SETUID, SETGID and KILL",
			cfg:       types.ContainerConfig{CapDrop: []string{"ALL"}},
			wantSteps: []string{"dumpable", "bounding", "ambient", "nnp", "seccomp", fmt.Sprintf("capset eff=%x perm=%x inh=0", uint64(keep), uint64(keep))},
		},
		{
			name:      "cap-drop KILL, unconfined, new privileges",
			cfg:       types.ContainerConfig{CapDrop: []string{"KILL"}, Seccomp: "unconfined", AllowNewPrivileges: true},
			wantSteps: []string{"dumpable", "bounding", "ambient", "capset eff=a80425fb perm=a80425fb inh=0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &recorder{}
			if err := finalizeInitWith(&tt.cfg, r.ops(40)); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.steps, tt.wantSteps) {
				t.Errorf("steps:\n%q\nwant:\n%q", r.steps, tt.wantSteps)
			}
			// The program's bounding set is the container's, not init's.
			want, _ := capabilitySet(tt.cfg.CapAdd, tt.cfg.CapDrop, 40)
			if r.dropped != namedUpTo(40)&^want {
				t.Errorf("dropped %q, want everything but %q", r.dropped.names(), want.names())
			}
		})
	}
}

// An invalid configuration changes nothing.
func TestFinalizeInvalidConfig(t *testing.T) {
	for _, tt := range []struct {
		name    string
		cfg     types.ContainerConfig
		wantErr string
	}{
		{"unknown capability", types.ContainerConfig{CapAdd: []string{"FLY"}}, `unknown capability "FLY"`},
		{"capability unknown to the kernel", types.ContainerConfig{CapAdd: []string{"CHECKPOINT_RESTORE"}}, "not supported by the running kernel"},
		{"seccomp profile", types.ContainerConfig{Seccomp: "/etc/profile.json"}, `seccomp profile "/etc/profile.json" is not supported`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &recorder{}
			err := finalizeWith(&tt.cfg, rootUser, r.ops(39))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Finalize: %v, want %q", err, tt.wantErr)
			}
			err = finalizeInitWith(&tt.cfg, r.ops(39))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("FinalizeInit: %v, want %q", err, tt.wantErr)
			}
			if len(r.steps) != 0 {
				t.Errorf("steps ran: %q", r.steps)
			}
		})
	}
}

// A failing step stops the sequence, with an error naming it.
func TestFinalizeStopsAtFailure(t *testing.T) {
	for _, tt := range []struct {
		failAt    string
		wantSteps []string
		wantErr   string
	}{
		{"bounding", []string{"bounding"}, "drop CAP_DAC_READ_SEARCH from the bounding set"},
		{"ambient", []string{"bounding", "ambient"}, "clear the ambient capabilities"},
		{"nnp", []string{"bounding", "ambient", "nnp"}, "PR_SET_NO_NEW_PRIVS"},
		{"seccomp", []string{"bounding", "ambient", "nnp", "seccomp"}, "fake failure"},
		{"user", []string{"bounding", "ambient", "nnp", "seccomp", "user 1000:1000 [1000 50]"}, "fake failure"},
		{"capset", []string{"bounding", "ambient", "nnp", "seccomp", "user 1000:1000 [1000 50]", "capset eff=0 perm=0 inh=0"}, "capset"},
	} {
		t.Run(tt.failAt, func(t *testing.T) {
			r := &recorder{failAt: tt.failAt}
			err := finalizeWith(&types.ContainerConfig{}, aliceUser, r.ops(40))
			if !errors.Is(err, errFake) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want %q wrapping the failure", err, tt.wantErr)
			}
			if !slices.Equal(r.steps, tt.wantSteps) {
				t.Errorf("steps:\n%q\nwant:\n%q", r.steps, tt.wantSteps)
			}
		})
	}
	r := &recorder{failAt: "dumpable"}
	if err := finalizeInitWith(&types.ContainerConfig{}, r.ops(40)); !errors.Is(err, errFake) || !slices.Equal(r.steps, []string{"dumpable"}) {
		t.Errorf("FinalizeInit with a failing PR_SET_DUMPABLE: %v, steps %q", err, r.steps)
	}
}

func TestCapData(t *testing.T) {
	hdr, data := capData(capBit(0)|capBit(40), capBit(33), 0)
	if hdr.Version != unix.LINUX_CAPABILITY_VERSION_3 || hdr.Pid != 0 {
		t.Errorf("header %+v", *hdr)
	}
	want := [2]unix.CapUserData{{Effective: 1}, {Effective: 1 << 8, Permitted: 1 << 1}}
	if *data != want {
		t.Errorf("data %+v, want %+v", *data, want)
	}
}

func TestIgnoreEINVAL(t *testing.T) {
	if ignoreEINVAL(unix.EINVAL) != nil || ignoreEINVAL(nil) != nil || ignoreEINVAL(unix.EPERM) != unix.EPERM {
		t.Error("ignoreEINVAL")
	}
}
