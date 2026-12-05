package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/volume"
)

func TestVolumeList(t *testing.T) {
	list := []volume.Volume{{Name: "a"}, {Name: "data"}, {Name: strings.Repeat("f", 64)}}
	var out bytes.Buffer
	if err := volumeList(&out, list, false); err != nil {
		t.Fatal(err)
	}
	want := "" +
		"DRIVER   VOLUME NAME\n" +
		"local    a\n" +
		"local    data\n" +
		"local    " + strings.Repeat("f", 64) + "\n"
	if out.String() != want {
		t.Errorf("volume ls =\n%s\nwant\n%s", out.String(), want)
	}
	out.Reset()
	if err := volumeList(&out, list, true); err != nil {
		t.Fatal(err)
	}
	if want := "a\ndata\n" + strings.Repeat("f", 64) + "\n"; out.String() != want {
		t.Errorf("volume ls -q = %q, want %q", out.String(), want)
	}
	out.Reset()
	if err := volumeList(&out, nil, false); err != nil || out.String() != "DRIVER   VOLUME NAME\n" {
		t.Errorf("volume ls with no volume = %q, %v", out.String(), err)
	}
}

func TestVolumeInspected(t *testing.T) {
	v := &volume.Volume{
		Name:       "data",
		Mountpoint: "/var/lib/gocker/volumes/data/_data",
		CreatedAt:  time.Date(2026, 12, 4, 10, 30, 0, 123, time.FixedZone("X", 3600)),
	}
	b, err := json.Marshal(volumeInspectedOf(v))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"CreatedAt":"2026-12-04T09:30:00Z","Driver":"local",` +
		`"Mountpoint":"/var/lib/gocker/volumes/data/_data","Name":"data"}`
	if string(b) != want {
		t.Errorf("inspect element = %s, want %s", b, want)
	}
}

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestVolumeCommands(t *testing.T) {
	store := setRoot(t)
	root := os.Getenv("GOCKER_ROOT")

	code, stdout, stderr := runCLI("volume", "ls")
	if code != 0 || stdout != "DRIVER   VOLUME NAME\n" || stderr != "" {
		t.Errorf("ls, no volume: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// create: named (twice: idempotent), random, invalid.
	for i := 0; i < 2; i++ {
		if code, stdout, stderr := runCLI("volume", "create", "data"); code != 0 || stdout != "data\n" || stderr != "" {
			t.Errorf("create data: code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	}
	code, stdout, _ = runCLI("volume", "create")
	random := strings.TrimSuffix(stdout, "\n")
	if code != 0 || !hex64Re.MatchString(random) {
		t.Errorf("create without a name: code %d, stdout %q; want a 64-hex name", code, stdout)
	}
	if code, stdout, stderr := runCLI("volume", "create", "bad/name"); code != 1 || stdout != "" || !strings.Contains(stderr, "invalid volume name") {
		t.Errorf("create bad/name: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if code, _, stderr := runCLI("volume", "create", "a", "b"); code != exitCodeError || !strings.Contains(stderr, "--help") {
		t.Errorf("create a b: code %d, stderr %q; want a usage error", code, stderr)
	}

	// ls, sorted by name
	names := []string{"data", random}
	sort.Strings(names)
	code, stdout, _ = runCLI("volume", "ls")
	want := "DRIVER   VOLUME NAME\nlocal    " + names[0] + "\nlocal    " + names[1] + "\n"
	if code != 0 || stdout != want {
		t.Errorf("ls: code %d, stdout\n%s\nwant\n%s", code, stdout, want)
	}
	if code, stdout, _ := runCLI("volume", "ls", "-q"); code != 0 || stdout != names[0]+"\n"+names[1]+"\n" {
		t.Errorf("ls -q: code %d, stdout %q", code, stdout)
	}
	if code, _, _ := runCLI("volume", "ls", "x"); code != exitCodeError {
		t.Errorf("ls x: code %d, want a usage error", code)
	}

	// inspect: found ones are printed even when another is unknown.
	code, stdout, stderr = runCLI("volume", "inspect", "data", "nope")
	var got []map[string]string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("inspect output %q: %v", stdout, err)
	}
	mp := filepath.Join(root, "volumes", "data", "_data")
	if code != 1 || len(got) != 1 || got[0]["Name"] != "data" || got[0]["Mountpoint"] != mp ||
		got[0]["Driver"] != "local" || stderr != "gocker: no such volume: nope\n" {
		t.Errorf("inspect data nope: code %d, stdout %s, stderr %q", code, stdout, stderr)
	}
	if _, err := time.Parse(time.RFC3339, got[0]["CreatedAt"]); err != nil {
		t.Errorf("CreatedAt %q: %v", got[0]["CreatedAt"], err)
	}
	if !strings.HasPrefix(stdout, "[\n    {\n        \"CreatedAt\": ") {
		t.Errorf("inspect output not indented like inspect: %q", stdout)
	}
	if code, stdout, _ := runCLI("volume", "inspect", "data"); code != 0 || !strings.Contains(stdout, `"Name": "data"`) {
		t.Errorf("inspect data: code %d, stdout %q", code, stdout)
	}
	if code, stdout, _ := runCLI("volume", "inspect", "nope"); code != 1 || stdout != "[]\n" {
		t.Errorf("inspect nope: code %d, stdout %q", code, stdout)
	}

	// rm: a volume a stopped container mounts is refused until the
	// container is removed; the other names are still handled.
	if err := os.WriteFile(filepath.Join(mp, "f"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("ab", 32)
	cfg := &types.ContainerConfig{ID: id, Name: "user", Args: []string{"sh"},
		Volumes: []types.VolumeMount{{Name: "data", Source: mp, Destination: "/data"}}}
	if _, err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI("volume", "rm", "data", random, "nope")
	if code != 1 || stdout != random+"\n" ||
		!strings.Contains(stderr, "volume is in use - ["+id[:12]+"]") || !strings.Contains(stderr, "no such volume: nope") {
		t.Errorf("rm data random nope: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(mp, "f")); err != nil || string(b) != "hi" {
		t.Errorf("data of a volume in use: %q, %v", b, err)
	}
	if err := store.Delete(id); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCLI("volume", "rm", "data"); code != 0 || stdout != "data\n" || stderr != "" {
		t.Errorf("rm data once unused: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := os.Stat(mp); !os.IsNotExist(err) {
		t.Errorf("mountpoint after rm: %v", err)
	}
	if code, stdout, _ := runCLI("volume", "ls", "-q"); code != 0 || stdout != "" {
		t.Errorf("ls -q after rm: code %d, stdout %q", code, stdout)
	}
	if code, _, _ := runCLI("volume", "rm"); code != exitCodeError {
		t.Errorf("rm without a name: code %d, want a usage error", code)
	}
}

func TestVolumeCommandUsage(t *testing.T) {
	setRoot(t)
	code, stdout, stderr := runCLI("volume")
	if code != 0 || !strings.Contains(stdout, "Available Commands") || stderr != "" {
		t.Errorf("volume: code %d, stdout %q, stderr %q; want the help", code, stdout, stderr)
	}
	for _, sub := range []string{"create", "ls", "inspect", "rm"} {
		if !strings.Contains(stdout, "  "+sub+" ") {
			t.Errorf("help does not list %s:\n%s", sub, stdout)
		}
	}
	code, _, stderr = runCLI("volume", "prune")
	if code != exitCodeError || !strings.Contains(stderr, `unknown command "prune"`) {
		t.Errorf("volume prune: code %d, stderr %q; want a usage error", code, stderr)
	}
	// The command is listed by gocker --help.
	if _, stdout, _ := runCLI("--help"); !strings.Contains(stdout, "volume") {
		t.Errorf("gocker --help does not list volume:\n%s", stdout)
	}
}
