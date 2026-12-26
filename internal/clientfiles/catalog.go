// Package clientfiles lists concrete client settings paths shared by setup
// reviews, repository scans, change locks, policies and sandbox defaults.
// Each subsystem handles its own globs, instructions and directories.
package clientfiles

import "strings"

type File struct {
	Path    string // Relative, slash-separated, case-folded for comparison.
	Client  string
	Profile bool // Also inspect this location relative to the selected home.
}

var catalog = [...]File{
	{".claude/settings.json", "claude-code", true},
	{".claude/settings.local.json", "claude-code", true},
	{".claude/hooks.json", "claude-code", false},
	{".claude.json", "claude-code", true},
	{".codex/config.toml", "codex-cli", true},
	{".codex/hooks.json", "codex-cli", true},
	{".gemini/settings.json", "gemini-cli", true},
	{".gemini/config/hooks.json", "antigravity", true},
	{".gemini/config/mcp_config.json", "antigravity", true},
	{".agents/hooks.json", "antigravity", false},
	{".cursor/hooks.json", "cursor", true},
	{".cursor/mcp.json", "cursor", true},
	{".pi/agent/settings.json", "pi", true},
	{".pi/settings.json", "pi", false},
	{".t3/userdata/settings.json", "t3-code", true},
	{".copilot/mcp-config.json", "github-copilot", true},
	{".vscode/settings.json", "vscode/copilot", false},
	{".vscode/tasks.json", "vscode/copilot", false},
	{".vscode/mcp.json", "vscode/copilot", false},
	{".config/opencode/opencode.json", "opencode", true},
	{".config/opencode/opencode.jsonc", "opencode", true},
	{"opencode.json", "opencode", false},
	{"opencode.jsonc", "opencode", false},
	{".grok/settings.json", "grok", true},
	{".grok/config.toml", "grok", true},
	{"mcp_config.json", "antigravity", false},
	{".mcp.json", "mcp", false},
	{"mcp.json", "mcp", false},
}

// All returns a copy so consumers cannot change another subsystem's view.
func All() []File { return append([]File(nil), catalog[:]...) }

func Client(relative string) string {
	for _, f := range catalog {
		if relative == f.Path {
			return f.Client
		}
	}
	return ""
}

// IsControl also recognizes an absolute tool path and a nested project.
func IsControl(normalized string) bool {
	for _, f := range catalog {
		if normalized == f.Path || strings.HasSuffix(normalized, "/"+f.Path) {
			return true
		}
	}
	return false
}

func Paths() []string {
	paths := make([]string, 0, len(catalog))
	for _, f := range catalog {
		paths = append(paths, f.Path)
	}
	return paths
}
