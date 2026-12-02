package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestHumanDuration(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{-5 * time.Second, "Less than a second"},
		{0, "Less than a second"},
		{999 * time.Millisecond, "Less than a second"},
		{time.Second, "1 second"},
		{5 * time.Second, "5 seconds"},
		{59 * time.Second, "59 seconds"},
		{60 * time.Second, "About a minute"},
		{119 * time.Second, "About a minute"},
		{2 * time.Minute, "2 minutes"},
		{59 * time.Minute, "59 minutes"},
		{60 * time.Minute, "About an hour"},
		{89 * time.Minute, "About an hour"},
		{90 * time.Minute, "2 hours"},
		{47 * time.Hour, "47 hours"},
		{48 * time.Hour, "2 days"},
		{13 * 24 * time.Hour, "13 days"},
		{14 * 24 * time.Hour, "2 weeks"},
		{59 * 24 * time.Hour, "8 weeks"},
		{60 * 24 * time.Hour, "2 months"},
		{729 * 24 * time.Hour, "24 months"},
		{730 * 24 * time.Hour, "2 years"},
	} {
		if got := humanDuration(tc.d); got != tc.want {
			t.Errorf("humanDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestStatusString(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	zero, one, kill := 0, 1, 137
	for _, tc := range []struct {
		name string
		st   types.ContainerState
		want string
	}{
		{"created", types.ContainerState{Status: types.StatusCreated}, "Created"},
		{"running", types.ContainerState{Status: types.StatusRunning, StartedAt: now.Add(-3 * time.Minute)}, "Up 3 minutes"},
		{"running just now", types.ContainerState{Status: types.StatusRunning, StartedAt: now}, "Up Less than a second"},
		{"running no start", types.ContainerState{Status: types.StatusRunning}, "Up"},
		{"paused", types.ContainerState{Status: types.StatusPaused, StartedAt: now.Add(-time.Hour)}, "Up About an hour (Paused)"},
		{"exited 0", types.ContainerState{Status: types.StatusStopped, ExitCode: &zero, FinishedAt: now.Add(-2 * time.Minute)}, "Exited (0) 2 minutes ago"},
		{"exited 1", types.ContainerState{Status: types.StatusStopped, ExitCode: &one, FinishedAt: now.Add(-5 * time.Second)}, "Exited (1) 5 seconds ago"},
		{"killed", types.ContainerState{Status: types.StatusStopped, ExitCode: &kill, FinishedAt: now.Add(-48 * time.Hour)}, "Exited (137) 2 days ago"},
		{"vanished", types.ContainerState{Status: types.StatusStopped, FinishedAt: now.Add(-time.Second)}, "Exited (unknown) 1 second ago"},
		{"no finish time", types.ContainerState{Status: types.StatusStopped, ExitCode: &zero}, "Exited (0)"},
		{"other", types.ContainerState{Status: "removing"}, "Removing"},
		{"empty", types.ContainerState{}, "Unknown"},
	} {
		if got := statusString(&tc.st, now); got != tc.want {
			t.Errorf("%s: statusString = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFormatCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"ls"}, `"ls"`},
		{[]string{"echo", "hi"}, `"echo hi"`},
		{[]string{"12345678901234567890"}, `"12345678901234567890"`},
		{[]string{"123456789012345678901"}, `"1234567890123456789…"`},
		{[]string{"/bin/sh", "-c", "echo $$; hostname; ls /"}, `"/bin/sh -c echo $$;…"`},
		{[]string{"echo", `"q"`}, `"echo \"q\""`},
		{[]string{strings.Repeat("é", 25)}, `"` + strings.Repeat("é", 19) + `…"`},
		{nil, `""`},
	} {
		if got := formatCommand(tc.args); got != tc.want {
			t.Errorf("formatCommand(%q) = %s, want %s", tc.args, got, tc.want)
		}
	}
}

func TestEllipsis(t *testing.T) {
	if got := ellipsis("abcdef", 4); got != "abc…" {
		t.Errorf("ellipsis = %q", got)
	}
	if got := ellipsis("abcd", 4); got != "abcd" {
		t.Errorf("ellipsis = %q", got)
	}
	if got := ellipsis("abcd", 1); got != "…" {
		t.Errorf("ellipsis = %q", got)
	}
}
