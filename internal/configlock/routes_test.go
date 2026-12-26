package configlock

import "testing"

func TestClientConfigurationTracking(t *testing.T) {
	for _, path := range []string{".copilot/mcp-config.json", ".claude.json", ".gemini/config/mcp_config.json", ".grok/config.toml", ".config/opencode/opencode.json", "opencode.json", "opencode.jsonc", ".t3/userdata/settings.json", ".vscode/tasks.json", ".pi/agent/settings.json"} {
		if !isTrackedAIFile(path) {
			t.Errorf("untracked client file %s", path)
		}
	}
}
