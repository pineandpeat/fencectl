package probe

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

// The host may report an absolute path through the OS alias of the same
// project. It must never be enough for two different roots to share the
// same suffix.
func TestPhysicalProjectRoot(t *testing.T) {
	base := t.TempDir()
	project := filepath.Join(base, "project")
	alias := filepath.Join(base, "project-alias")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, alias); err != nil {
		t.Skip("OS does not permit a directory symlink")
	}
	t.Chdir(project)
	cfg := policy.DefaultConfig()
	name := NewDir()
	for _, leaf := range []string{Control, Restricted} {
		path := filepath.Join(name, leaf)
		expected := Receipt(path, "single-session", cfg)
		if expected == "" {
			t.Fatal("expected relative receipt")
		}
		if got := Receipt(filepath.Join(base, path), "single-session", cfg); got != "" {
			t.Fatal("accepted a different project")
		}
		if got := Receipt(filepath.Join(alias, path), "single-session", cfg); got != expected {
			t.Errorf("did not match the same project through its alias for %s", leaf)
		}
	}
}
