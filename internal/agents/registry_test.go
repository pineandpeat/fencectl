package agents

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallAllAndDetectProtectedCoverage(t *testing.T) {
	dir := t.TempDir()
	// Create .git so git-hook also installs
	if err := os.MkdirAll(filepath.Join(dir, ".git", "hooks"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}

	written, err := Install("all", dir)
	if err != nil {
		t.Fatalf("Install all: %v", err)
	}
	if len(written) < 7 {
		t.Fatalf("expected >=7 installed config files, got %d: %v", len(written), written)
	}

	// Re-installing must be idempotent
	if _, err := Install("claude", dir); err != nil {
		t.Fatalf("idempotent install claude: %v", err)
	}

	infos := DetectAll(t.TempDir(), dir)
	protected := make(map[string]bool)
	for _, info := range infos {
		if info.Protected {
			protected[info.ID] = true
		}
	}
	for _, id := range []string{"claude", "codex", "gemini", "antigravity", "pi", "cursor"} {
		if !protected[id] {
			t.Errorf("expected agent %q to show protected=true after install", id)
		}
	}
}
