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
