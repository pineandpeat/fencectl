package scanner

import "testing"

func TestScanAgentFileSecretsDetectsRealKeysAndSkipsPlaceholders(t *testing.T) {
	leaked := "# Agent Setup\nexport OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz987654\n"
	findings := ScanAgentFileSecrets("CLAUDE.md", leaked)
	if len(findings) != 1 || findings[0].RuleID != "config/hardcoded-secret-in-agent-file" {
		t.Fatalf("expected 1 hardcoded-secret finding, got %+v", findings)
	}

	benign := "# Agent Setup\nOPENAI_API_KEY=sk-proj-YOUR_API_KEY_PLACEHOLDER_123456\n"
	if got := ScanAgentFileSecrets("CLAUDE.md", benign); len(got) != 0 {
		t.Fatalf("expected 0 findings for placeholder key, got %+v", got)
	}

	if got := ScanAgentFileSecrets("CLAUDE.md.example", leaked); len(got) != 0 {
		t.Fatalf("expected 0 findings for .example file, got %+v", got)
	}
}
