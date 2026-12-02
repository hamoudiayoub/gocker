package container

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// ErrProcessGone is returned by SignalProcess when the process no longer
// exists, is a zombie, or its PID now belongs to another process.
var ErrProcessGone = errors.New("process is gone")

// procStat is the part of /proc/<pid>/stat that Gocker uses.
type procStat struct {
	state     byte   // field 3: R, S, D, Z, X...
	startTime uint64 // field 22: start time in clock ticks since boot
}

// parseProcStat parses the content of /proc/<pid>/stat. Field 2 (comm) is
// wrapped in parentheses but may itself contain spaces and parentheses, so
// the remaining fields are read after the LAST ')'.
func parseProcStat(data []byte) (procStat, error) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return procStat{}, errors.New("malformed stat: no ')' after comm")
	}
	// fields[0] is field 3 (state), so field N is fields[N-3].
	fields := bytes.Fields(data[end+1:])
	const startTimeField = 22
	if len(fields) < startTimeField-2 {
		return procStat{}, fmt.Errorf("malformed stat: %d fields after comm", len(fields))
	}
	if len(fields[0]) != 1 {
		return procStat{}, fmt.Errorf("malformed stat: state %q", fields[0])
	}
	start, err := strconv.ParseUint(string(fields[startTimeField-3]), 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("malformed stat: start time: %w", err)
	}
	return procStat{state: fields[0][0], startTime: start}, nil
}

func readProcStat(pid int) (procStat, error) {
	if pid <= 0 {
		return procStat{}, fmt.Errorf("invalid pid %d", pid)
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procStat{}, err
	}
	st, err := parseProcStat(data)
	if err != nil {
		return procStat{}, fmt.Errorf("/proc/%d/stat: %w", pid, err)
	}
	return st, nil
}

// ProcessStartTime returns field 22 of /proc/<pid>/stat: the time the
// process started, in clock ticks since boot. Together with the PID it
// identifies a process across PID reuse.
func ProcessStartTime(pid int) (uint64, error) {
	st, err := readProcStat(pid)
	if err != nil {
		return 0, err
	}
	return st.startTime, nil
}

// ProcessAlive reports whether pid exists, is not a zombie and, when
// startTime is non-zero, still has that start time (i.e. the PID was not
// reused by another process).
func ProcessAlive(pid int, startTime uint64) bool {
	st, err := readProcStat(pid)
	if err != nil {
		return false
	}
	if st.state == 'Z' || st.state == 'X' {
		return false
	}
	return startTime == 0 || st.startTime == startTime
}

// SignalProcess sends sig to pid only if it is still the process that
// started at startTime (see ProcessAlive). It returns ErrProcessGone
// otherwise. On kernels with pidfd support the handle is taken before the
// check, so the signal cannot reach a process that reused the PID.
func SignalProcess(pid int, startTime uint64, sig os.Signal) error {
	if pid <= 0 {
		return ErrProcessGone
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("find process %d: %w", pid, err)
	}
	defer p.Release()
	if !ProcessAlive(pid, startTime) {
		return ErrProcessGone
	}
	if err := p.Signal(sig); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return ErrProcessGone
		}
		return fmt.Errorf("signal process %d: %w", pid, err)
	}
	return nil
}

// WaitProcessGone polls until ProcessAlive(pid, startTime) is false or
// timeout elapses. It reports whether the process is gone.
func WaitProcessGone(pid int, startTime uint64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for ProcessAlive(pid, startTime) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}
