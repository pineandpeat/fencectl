package agents

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexInstallUsesOfficialPreToolUseAndDoctorTiers(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()

	// 1. Legacy BeforeTool config MUST be detected as "misconfigured", NOT protected!
	codexDir := filepath.Join(proj, ".codex")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"hooks":{"BeforeTool":[{"matcher":"bash","hooks":[{"type":"command","command":"fencectl hook codex"}]}]}}`
	hooksPath := filepath.Join(codexDir, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}

	findCodex := func() AgentInfo {
		for _, info := range DetectAll(home, proj) {
			if info.ID == "codex" {
				return info
			}
		}
		t.Fatal("codex missing from DetectAll")
		return AgentInfo{}
	}

	info := findCodex()
	if info.Status != "misconfigured" || info.Protected {
		t.Fatalf("expected legacy BeforeTool to be status=misconfigured protected=false, got %+v", info)
	}

	// 2. Installing codex migrates away legacy BeforeTool and writes official PreToolUse with Bash + apply_patch.
	if _, err := InstallWithOptions("codex", proj, home, InstallOptions{Shadow: true}); err != nil {
		t.Fatalf("InstallWithOptions(codex, shadow): %v", err)
	}
	raw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	hooksObj := parsed["hooks"].(map[string]any)
	if _, hasLegacy := hooksObj["BeforeTool"]; hasLegacy {
		t.Fatalf("expected legacy BeforeTool removed on upgrade, got: %s", string(raw))
	}
	preList, ok := hooksObj["PreToolUse"].([]any)
	if !ok || len(preList) != 1 {
		t.Fatalf("expected 1 PreToolUse entry, got: %s", string(raw))
	}
	entryStr := string(raw)
	if !strings.Contains(entryStr, "Bash|apply_patch") || !strings.Contains(entryStr, "fencectl hook codex --shadow") {
		t.Fatalf("expected official Bash|apply_patch matcher and --shadow command, got: %s", entryStr)
	}

	// Re-installing without --shadow updates in place without duplicating entries.
	if _, err := InstallWithOptions("codex", proj, home, InstallOptions{Shadow: false}); err != nil {
		t.Fatalf("InstallWithOptions(codex, enforce): %v", err)
	}
	raw2, _ := os.ReadFile(hooksPath)
	if strings.Contains(string(raw2), "--shadow") {
		t.Fatalf("expected --shadow removed on enforce reinstall, got: %s", string(raw2))
	}

	// 3. Doctor distinguishes configured (requires-trust) vs disabled in config.toml without claiming current enforcement.
	info = findCodex()
	if info.Status != "configured" || info.Trusted != "requires-trust" || info.Verified {
		t.Fatalf("expected status=configured trusted=requires-trust verified=false, got %+v", info)
	}

	// Disabling hooks in config.toml marks codex misconfigured + protected=false.
	cfgPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[features]\nhooks = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info = findCodex()
	if info.Status != "misconfigured" || info.Protected || info.Trusted != "disabled" {
		t.Fatalf("expected disabled config.toml to report misconfigured/disabled, got %+v", info)
	}
	_ = os.Remove(cfgPath)

	// Historical records cannot attest to the current workspace, binary or trust.
	auditDir := filepath.Join(home, ".fencectl")
	_ = os.MkdirAll(auditDir, 0o700)
	_ = os.WriteFile(filepath.Join(auditDir, "audit.jsonl"), []byte(`{"seq":1,"source":"hook:codex:Bash","action":"allow"}`+"\n"), 0o600)
	info = findCodex()
	if info.Status != "configured" || info.Verified || info.Protected {
		t.Fatalf("stale entry changed current status, got %+v", info)
	}
}

func TestInstallGitHookLosslessChainingAndByteForByteRestore(t *testing.T) {
	proj := t.TempDir()
	if err := exec.Command("git", "init", "-q", proj).Run(); err != nil {
		t.Fatal(err)
	}
	hooksDir := filepath.Join(proj, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origHook := "#!/bin/sh\necho user-custom-linter-ran\nexit 0\n"
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookPath, []byte(origHook), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Install preserves existing user pre-commit in .fencectl-backup and chains it.
	if _, err := Install("git-hook", proj); err != nil {
		t.Fatalf("Install(git-hook): %v", err)
	}
	backupPath := hookPath + gitHookBackupSuffix
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("expected backup hook at %s: %v", backupPath, err)
	}
	if string(backupBytes) != origHook {
		t.Fatalf("backup hook content mismatch: got %q want %q", string(backupBytes), origHook)
	}
	wrapperBytes, _ := os.ReadFile(hookPath)
	if !strings.Contains(string(wrapperBytes), "fencectl diff-gate --staged") || !strings.Contains(string(wrapperBytes), "pre-commit.fencectl-backup") {
		t.Fatalf("expected chained wrapper hook, got:\n%s", string(wrapperBytes))
	}

	// Re-installing must NOT overwrite the preserved backup.
	if _, err := Install("git-hook", proj); err != nil {
		t.Fatalf("idempotent Install(git-hook): %v", err)
	}
	backupBytes2, _ := os.ReadFile(backupPath)
	if string(backupBytes2) != origHook {
		t.Fatalf("idempotent reinstall corrupted backup hook!")
	}

	// 2. Uninstall restores user's original pre-commit byte-for-byte and removes backup file.
	if _, err := Uninstall("git-hook", proj, false, ""); err != nil {
		t.Fatalf("Uninstall(git-hook): %v", err)
	}
	restored, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("expected restored user hook: %v", err)
	}
	if string(restored) != origHook {
		t.Fatalf("restored hook mismatch: got %q want %q", string(restored), origHook)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after restore")
	}
}
