package container

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// statLine builds a /proc/<pid>/stat line with the given comm, state and
// start time (field 22); the other numeric fields are filler.
func statLine(pid, comm, state, start string) string {
	f := []string{pid, "(" + comm + ")", state}
	for n := 4; n <= 52; n++ {
		switch n {
		case 22:
			f = append(f, start)
		default:
			f = append(f, "7")
		}
	}
	return strings.Join(f, " ") + "\n"
}

func TestParseProcStat(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		state      byte
		start      uint64
	}{
		{"plain", statLine("42", "sleep", "S", "123456"), 'S', 123456},
		{"spaces", statLine("42", "my prog", "R", "99"), 'R', 99},
		{"paren space paren", statLine("42", "a) (b", "S", "777"), 'S', 777},
		{"tricky comm", statLine("42", ") (1 2 3) Z 4 (", "D", "31337"), 'D', 31337},
		{"zombie", statLine("42", "defunct", "Z", "5"), 'Z', 5},
		{"empty comm", statLine("42", "", "S", "18446744073709551615"), 'S', 18446744073709551615},
	} {
		got, err := parseProcStat([]byte(tc.line))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got.state != tc.state || got.startTime != tc.start {
			t.Errorf("%s: got state %c start %d, want %c %d", tc.name, got.state, got.startTime, tc.state, tc.start)
		}
	}

	// A real line from Linux, with a comm containing ") (".
	real := "1234 (x) (y) S 1 1234 1234 0 -1 4194560 120 0 0 0 0 0 0 0 20 0 1 0 8675309 4558848 214 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0"
	got, err := parseProcStat([]byte(real))
	if err != nil || got.startTime != 8675309 || got.state != 'S' {
		t.Errorf("real line: got %+v, %v", got, err)
	}

	for _, bad := range []string{
		"",
		"1234 noparens S 1 2 3",
		"1234 (short) S 1 2 3",
		statLine("1", "x", "S", "notanumber"),
		statLine("1", "x", "SS", "1"),
	} {
		if _, err := parseProcStat([]byte(bad)); err == nil {
			t.Errorf("parseProcStat(%q) succeeded, want error", bad)
		}
	}
}

func TestProcessStartTimeSelf(t *testing.T) {
	start, err := ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if start == 0 {
		t.Fatal("start time of self is 0")
	}
	if !ProcessAlive(os.Getpid(), start) {
		t.Error("ProcessAlive(self, start) = false")
	}
	if !ProcessAlive(os.Getpid(), 0) {
		t.Error("ProcessAlive(self, 0) = false")
	}
	if ProcessAlive(os.Getpid(), start+1) {
		t.Error("ProcessAlive(self, wrong start) = true: PID reuse not detected")
	}
	if ProcessAlive(0, 0) || ProcessAlive(-1, 0) {
		t.Error("ProcessAlive accepted a non-positive pid")
	}
	if _, err := ProcessStartTime(-5); err == nil {
		t.Error("ProcessStartTime(-5) succeeded")
	}
}

func TestSignalProcessAndZombie(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	defer cmd.Process.Kill()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	if !ProcessAlive(pid, start) {
		t.Fatal("child not alive")
	}
	// Wrong start time: the signal must not be sent.
	if err := SignalProcess(pid, start+1, syscall.SIGKILL); !errors.Is(err, ErrProcessGone) {
		t.Fatalf("SignalProcess with wrong start time: %v, want ErrProcessGone", err)
	}
	if !ProcessAlive(pid, start) {
		t.Fatal("child killed despite wrong start time")
	}
	if err := SignalProcess(pid, start, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// Not reaped yet: the child is a zombie, which counts as gone.
	if !WaitProcessGone(pid, start, 5*time.Second) {
		t.Fatal("child still alive after SIGKILL")
	}
	cmd.Wait()
	if err := SignalProcess(pid, start, syscall.SIGKILL); !errors.Is(err, ErrProcessGone) {
		t.Fatalf("SignalProcess after reap: %v, want ErrProcessGone", err)
	}
}
