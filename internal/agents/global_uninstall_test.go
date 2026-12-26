package agents

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallGlobalAndUninstallPreservesUserSettings(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()

	// Seed an existing ~/.claude/settings.json with user theme + custom hook that must survive install/uninstall.
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := `{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"my-custom-linter"}]}]}}`
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}

	written, err := InstallGlobal("all", home)
	if err != nil {
		t.Fatalf("InstallGlobal(all): %v", err)
	}
	if len(written) != 6 {
		t.Fatalf("expected 6 global files installed, got %d (%v)", len(written), written)
	}

	// Verify DetectAll recognizes globally installed Claude hook without inferring trust.
	infos := DetectAll(home, proj)
	foundClaude := false
	for _, info := range infos {
		if info.ID == "claude" {
			foundClaude = true
			if !info.Configured || info.Scope != "global" || info.Verified || info.Protected {
				t.Fatalf("expected claude to be detected as configured via global hook")
			}
		}
	}
	if !foundClaude {
		t.Fatal("claude missing from DetectAll")
	}

	// Uninstall globally and ensure unrelated user settings & custom hook remain intact.
	removed, err := Uninstall("all", proj, true, home)
	if err != nil {
		t.Fatalf("Uninstall(all, global): %v", err)
	}
	if len(removed) != 6 {
		t.Fatalf("expected 6 global files cleaned, got %d (%v)", len(removed), removed)
	}

	afterRaw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterRaw)
	if strings.Contains(after, "fencectl") {
		t.Fatalf("expected fencectl hook removed, still present: %s", after)
	}
	if !strings.Contains(after, "my-custom-linter") {
		t.Fatalf("expected custom user hook preserved, got: %s", after)
	}
	var parsed map[string]any
	if err := json.Unmarshal(afterRaw, &parsed); err != nil {
		t.Fatalf("invalid JSON after uninstall: %v", err)
	}
	if parsed["theme"] != "dark" {
		t.Fatalf("expected theme=dark preserved, got %v", parsed["theme"])
	}
}
