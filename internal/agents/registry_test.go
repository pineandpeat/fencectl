package agents

import (
	"os/exec"
	"testing"
)

func TestInstallAllOffersConfigurationWithoutClaimingEnforcement(t *testing.T) {
	dir := t.TempDir()
	if err := exec.Command("git", "init", "-q", dir).Run(); err != nil {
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
	configured := make(map[string]bool)
	for _, info := range infos {
		if info.Protected || info.Verified {
			t.Fatalf("static check overstated protection: %+v", info)
		}
		if info.Configured && info.Mode == "enforce" {
			configured[info.ID] = true
		}
	}
	for _, id := range []string{"claude", "codex", "gemini", "antigravity", "pi", "cursor"} {
		if !configured[id] {
			t.Errorf("expected agent %q to show configured=true after install", id)
		}
	}
}
