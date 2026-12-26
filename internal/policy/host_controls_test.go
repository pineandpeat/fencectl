package policy

import "testing"

func TestDocumentedHostControlOptions(t *testing.T) {
	for _, name := range []string{".pi/agent/extensions/fencectl-guard.ts", ".gemini/config/hooks.json", ".agents/hooks.json", ".codex/hooks.json", ".cursor/hooks.json", ".gemini/settings.json", ".claude/settings.json", ".copilot/mcp-config.json", ".claude.json", ".gemini/config/mcp_config.json", ".grok/config.toml", ".config/opencode/opencode.json", "opencode.json", "opencode.jsonc", ".t3/userdata/settings.json", ".vscode/tasks.json", ".pi/agent/settings.json"} {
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
