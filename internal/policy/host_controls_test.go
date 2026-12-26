package policy

import "testing"

func TestDocumentedHostControlOptions(t *testing.T) {
	for _, name := range []string{".pi/agent/extensions/fencectl-guard.ts", ".gemini/config/hooks.json", ".agents/hooks.json", ".codex/hooks.json", ".cursor/hooks.json", ".gemini/settings.json", ".claude/settings.json"} {
		if !isAgentControlFile(name) {
			t.Errorf("missing control file %s", name)
		}
	}
	for _, v := range []bool{false, true} {
		findings := CheckSandboxDisableArgs("run_command", map[string]any{"BypassSandbox": v})
		if (len(findings) > 0) != v {
			t.Errorf("unexpected result for BypassSandbox=%v", v)
		}
	}
}
