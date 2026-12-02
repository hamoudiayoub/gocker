package paths

import (
	"path/filepath"
	"testing"
)

func TestRootOverride(t *testing.T) {
	t.Setenv("GOCKER_ROOT", "")
	if got := Root(); got != DefaultRoot {
		t.Fatalf("Root() = %q, want %q", got, DefaultRoot)
	}

	dir := t.TempDir()
	t.Setenv("GOCKER_ROOT", dir)
	if got, want := ContainerState("abc"), filepath.Join(dir, "containers", "abc", "state.json"); got != want {
		t.Fatalf("ContainerState() = %q, want %q", got, want)
	}
}
