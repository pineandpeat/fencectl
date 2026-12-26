package probe

import (
	"os"
	"path/filepath"
	"strings"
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
func TestChallengesAreBoundToSessionPathAndPolicy(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	cfg := policy.DefaultConfig()
	dir := NewDir()
	path := filepath.Join(dir, Control)
	expected := Receipt(path, "session-one", cfg)
	if expected == "" || strings.Contains(expected, "session-one") {
		t.Fatal("receipt must be opaque")
	}
	for _, alt := range []string{"normal.txt", filepath.Join(prefix+"old", Control), filepath.Join(prefix+strings.Repeat("z", 32), Control), filepath.Join("nonexistent", dir, Control), filepath.Join(dir, "different.txt")} {
		if Receipt(alt, "session-one", cfg) != "" {
			t.Errorf("accepted %s", alt)
		}
	}
	for _, other := range []string{Receipt(path, "session-two", cfg), Receipt(filepath.Join(dir, Restricted), "session-one", cfg), Receipt(filepath.Join(NewDir(), Control), "session-one", cfg)} {
		if other == "" || expected == other {
			t.Error("receipt reused")
		}
	}
	if Receipt(path, "", cfg) != "" || Receipt(path, "session-one", nil) != "" {
		t.Error("missing identity accepted")
	}
	cfg.Role = "readonly"
	if other := Receipt(path, "session-one", cfg); other == expected || other == "" {
		t.Error("policy change not reflected")
	}
	cfg.Mode = "shadow"
	if Receipt(path, "session-one", cfg) != "" {
		t.Error("observation treated as enforcement")
	}
}
