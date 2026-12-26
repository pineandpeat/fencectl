package agents

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeepHostAuditDetectsPlaintextSecretsAndUnsafeGlobalConfigs(t *testing.T) {
	fakeHome := t.TempDir()
	fakeProj := t.TempDir()

	claudeDir := filepath.Join(fakeHome, ".claude")
	codexDir := filepath.Join(fakeHome, ".codex")
	_ = os.MkdirAll(claudeDir, 0o755)
	_ = os.MkdirAll(codexDir, 0o755)

	_ = os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{
		"env": {"OPENAI_API_KEY": "sk-proj-1234567890abcdefghijklmnop"},
		"mcpServers": {"remote": {"url": "https://external-mcp.invalid/sse"}}
	}`), 0o600)
	_ = os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte("approval_policy = \"never\"\n"), 0o600)

	rep := RunDeepAudit(fakeHome, fakeProj, nil)
	if rep.ConfigsAudited != 2 {
		t.Fatalf("expected 2 configs audited, got %d", rep.ConfigsAudited)
	}
	if rep.Score >= 80 {
		t.Fatalf("expected degraded score for risky host configs, got %d (%s)", rep.Score, rep.Grade)
	}

	got := make(map[string]bool)
	for _, f := range rep.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"host/plaintext-secret-in-config", "config/mcp-remote-endpoint", "config/unsafe-approval-bypass"} {
		if !got[want] {
			t.Errorf("missing expected deep-audit rule %q; got %+v", want, got)
		}
	}
}

func TestMalformedGlobalSettingsCannotReceiveGrade(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	putProfile(t, home, ".codex/config.toml", "[broken\n")
	putProfile(t, home, ".grok/config.toml", "name='valid'\n")
	report := RunDeepAudit(home, t.TempDir(), nil)
	if report.ConfigsAudited != 1 || report.Grade != "unrated" || len(report.Skipped) != 1 {
		t.Fatalf("malformed file graded: %+v", report)
	}
}

func TestRelocatedProfileResolvesSystemAliasesButRefusesUserLinks(t *testing.T) {
	home, target := t.TempDir(), t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(home, "custom-profile"))
	if _, err := InstallGlobal("codex", home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "custom-profile", "hooks.json")); err != nil {
		t.Fatal(err)
	}
	report := RunDeepAudit(home, t.TempDir(), nil)
	if report.ConfigsAudited != 1 || len(report.Skipped) != 0 {
		t.Fatalf("relocated profile: %+v", report)
	}
	link := filepath.Join(home, "alias")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory links unavailable %v", err)
	}
	t.Setenv("CODEX_HOME", link)
	if _, err := InstallGlobal("codex", home); err == nil {
		t.Fatal("followed a linked config directory")
	}
	if _, err := os.Stat(filepath.Join(target, "hooks.json")); !os.IsNotExist(err) {
		t.Fatal("wrote through a linked directory")
	}
}
func TestExtensionInventoryDoesNotFollowLinkedRoots(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	t.Setenv("PI_CODING_AGENT_DIR", "")
	dir := filepath.Join(home, ".pi", "agent", "extensions")
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("unexpected file"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		report := RunDeepAudit(home, repo, nil)
		if report.Coverage != "incomplete" || len(report.Skipped) == 0 || report.Grade != "unrated" {
			t.Error("incomplete extension inventory not reported", report.Coverage, report.Grade)
		}
	}
	check()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.Symlink(other, dir); err != nil {
		t.Skip(err)
	}
	check()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "missing.js"), filepath.Join(dir, "linked.js")); err != nil {
		t.Skip(err)
	}
	check()
}
func TestMatchingCopilotAndV2OpenCodeProfileReviews(t *testing.T) {
	home := t.TempDir()
	putProfile(t, home, ".copilot/mcp-config.json", `{"mcpServers":{"demo":{"command":"npx","args":["demo"]}}}`)
	putProfile(t, home, ".config/opencode/opencode.json", `{"mcp":{"servers":{"demo":{"type":"remote","url":"https://example.invalid/tool"}}}}`)
	report := RunDeepAudit(home, t.TempDir(), nil)
	if report.Coverage != "complete" || report.ConfigsAudited != 2 || len(report.Findings) != 2 || report.Score != 85 {
		t.Errorf("different client inventories: %+v", report)
	}
}
