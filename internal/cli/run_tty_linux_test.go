package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/tty"
)

// The user's terminal is a real pty here (no container is started).

func ttTermiosOf(t *testing.T, f *os.File) unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return *tio
}

func ttIsRaw(tio unix.Termios) bool { return tio.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) == 0 }

// ttRunOnTerminal runs the CLI with a pty slave as stdin and stdout.
func ttRunOnTerminal(t *testing.T, args ...string) (code int, user *tty.Pair, stderr string) {
	t.Helper()
	user, err := tty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { user.Close() })
	var errb bytes.Buffer
	code = execute(args, streams{in: user.Slave, out: user.Slave, err: &errb})
	return code, user, errb.String()
}

func TestRunInteractiveTTYRawMode(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	var during unix.Termios
	var opts shim.Options
	f.run = func(o shim.Options) (int, error) {
		opts = o
		if o.Terminal != nil {
			during = ttTermiosOf(t, o.Terminal)
		}
		return 4, nil
	}
	code, user, stderr := ttRunOnTerminal(t, "run", "-it", "--rootfs", t.TempDir(), "sh")
	if code != 4 {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if opts.Terminal != user.Slave || opts.Stdin != user.Slave || opts.Stdout != user.Slave {
		t.Fatalf("options %+v: want the terminal as Terminal, Stdin and Stdout", opts)
	}
	if !ttIsRaw(during) {
		t.Errorf("terminal not in raw mode while the container runs: lflag %#x", during.Lflag)
	}
	if after := ttTermiosOf(t, user.Slave); ttIsRaw(after) || after.Lflag&unix.ICANON == 0 {
		t.Errorf("terminal not restored: lflag %#x", after.Lflag)
	}
}

func TestRunTTYRestoresTerminalOnError(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	f.run = func(o shim.Options) (int, error) { return -1, errors.New("clone: operation not permitted") }
	before := func() unix.Termios {
		p, err := tty.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		return ttTermiosOf(t, p.Slave)
	}()
	code, user, stderr := ttRunOnTerminal(t, "run", "-it", "--rootfs", t.TempDir(), "sh")
	if code != 125 || !strings.Contains(stderr, "clone: operation not permitted") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if after := ttTermiosOf(t, user.Slave); after != before {
		t.Errorf("terminal not restored after an error: %+v, want %+v", after, before)
	}
}

func TestRunTTYWithoutInteractiveKeepsCookedMode(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	var during unix.Termios
	var opts shim.Options
	f.run = func(o shim.Options) (int, error) {
		opts = o
		during = ttTermiosOf(t, o.Terminal)
		return 0, nil
	}
	code, user, stderr := ttRunOnTerminal(t, "run", "-t", "--rootfs", t.TempDir(), "sh")
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	// Without -i, Ctrl-C must still reach gocker, which forwards it.
	if ttIsRaw(during) || opts.Stdin != nil || opts.Terminal != user.Slave {
		t.Errorf("raw %v, stdin %v, terminal %v; want cooked, no stdin, the terminal for its size", ttIsRaw(during), opts.Stdin, opts.Terminal)
	}
}

func TestRunInteractiveWithoutTTYLeavesTerminal(t *testing.T) {
	setRoot(t)
	f := installFakeShim(t)
	var during unix.Termios
	var opts shim.Options
	f.run = func(o shim.Options) (int, error) {
		opts = o
		during = ttTermiosOf(t, o.Stdin.(*os.File))
		return 0, nil
	}
	code, _, stderr := ttRunOnTerminal(t, "run", "-i", "--rootfs", t.TempDir(), "sh")
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if ttIsRaw(during) || opts.Terminal != nil {
		t.Errorf("raw %v, terminal %v; want the terminal untouched without -t", ttIsRaw(during), opts.Terminal)
	}
}
