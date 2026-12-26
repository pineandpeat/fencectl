package sandbox

import (
	"slices"
	"testing"
)

func TestDefaultHostControlsCoverInstalledPaths(t *testing.T) {
	for _, file := range []string{".pi/extensions", ".pi/agent/extensions", ".gemini/config/hooks.json", ".agents/hooks.json", ".gemini/settings.json", ".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json", ".copilot/mcp-config.json", ".claude.json", ".gemini/config/mcp_config.json", ".grok/config.toml", ".config/opencode/opencode.json", "opencode.json", "opencode.jsonc", ".t3/userdata/settings.json", ".vscode/tasks.json", ".pi/agent/settings.json"} {
		if !slices.Contains(DefaultProtectedWorkspaceSubpaths, file) {
			t.Errorf("path not covered: %s", file)
		}
	}
}
