package sandbox

import (
	"slices"
	"testing"
)

func TestDefaultHostControlsCoverInstalledPaths(t *testing.T) {
	for _, file := range []string{".pi/extensions", ".pi/agent/extensions", ".gemini/config/hooks.json", ".agents/hooks.json", ".gemini/settings.json", ".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json"} {
		if !slices.Contains(DefaultProtectedWorkspaceSubpaths, file) {
			t.Errorf("path not covered: %s", file)
		}
	}
}
