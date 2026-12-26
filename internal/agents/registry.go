// Package agents owns hook definitions and their reversible installation.
package agents

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AgentInfo describes a static configuration. It does not attest to a live host.
type AgentInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Installed     bool   `json:"installed"`
	ConfigPath    string `json:"config_path,omitempty"`
	Status        string `json:"status"`
	Mode          string `json:"mode,omitempty"`
	Scope         string `json:"scope,omitempty"`
	Configured    bool   `json:"configured"`
	Trusted       string `json:"trusted,omitempty"`
	Verified      bool   `json:"verified"`
	Protected     bool   `json:"protected"`
	StatusDetail  string `json:"status_detail,omitempty"`
	InstallMethod string `json:"install_method"`
}

// InstallOptions controls global vs project scope and shadow (observe-only) mode during install.
type InstallOptions struct {
	Global bool
	Shadow bool
	DryRun bool
}

const (
	gitHookManagedMarker = "# fencectl-managed-pre-commit"
	gitHookBackupSuffix  = ".fencectl-backup"

	claudeHookEvent   = "PreToolUse"
	claudeHookMatcher = "Bash|Read|Write|Edit|MultiEdit|WebFetch"

	// Official OpenAI Codex CLI Hooks contract: PreToolUse with Bash + apply_patch matchers.
	codexHookEvent   = "PreToolUse"
	codexHookMatcher = "Bash|apply_patch"
)

type spec struct {
	id, name                        string
	binaries                        []string
	project, global, event, matcher string
	method                          string
}

var catalog = []spec{
	{id: "claude", name: "Claude Code", binaries: []string{"claude"}, project: ".claude/settings.json", event: claudeHookEvent, matcher: claudeHookMatcher},
	{id: "codex", name: "OpenAI Codex CLI", binaries: []string{"codex"}, project: ".codex/hooks.json", event: codexHookEvent, matcher: codexHookMatcher},
	{id: "gemini", name: "Gemini CLI", binaries: []string{"gemini"}, project: ".gemini/settings.json", event: "BeforeTool", matcher: "run_shell_command|read_file|write_file|replace|web_fetch"},
	{id: "antigravity", name: "Antigravity (agy)", binaries: []string{"agy"}, project: ".agents/hooks.json", global: ".gemini/config/hooks.json", event: "PreToolUse", matcher: "run_command|read_file|write_file|edit_file|read_url_content"},
	{id: "cursor", name: "Cursor", binaries: []string{"cursor-agent", "cursor"}, project: ".cursor/hooks.json", event: "preToolUse"},
	{id: "pi", name: "Pi (pi-coding-agent)", binaries: []string{"pi"}, project: ".pi/extensions/fencectl-guard.ts", global: ".pi/agent/extensions/fencectl-guard.ts"},
	{id: "t3-code", name: "T3 Code", binaries: []string{"t3", "t3-code"}, method: "Manually wrap selected MCP servers with fencectl mcp-proxy"},
	{id: "windsurf", name: "Windsurf / Devin", binaries: []string{"windsurf", "devin"}, method: "MCP proxy or repository scan"},
	{id: "copilot", name: "Copilot CLI / VS Code", binaries: []string{"copilot"}, method: "MCP proxy or GitHub Action"},
	{id: "opencode", name: "OpenCode", binaries: []string{"opencode"}, method: "MCP proxy or fencectl exec"},
	{id: "cline-roo", name: "Cline / legacy Roo configs", binaries: []string{"cline"}, method: "MCP proxy or repository scan"},
	{id: "grok-aider", name: "Grok CLI / Aider", binaries: []string{"grok", "aider"}, method: "Git pre-commit or fencectl exec"},
}

func (s spec) path(base string, global bool) (string, error) {
	file := s.project
	if global {
		if s.global != "" {
			file = s.global
		}
		var key string
		switch s.id {
		case "codex":
			key = "CODEX_HOME"
		case "claude":
			key = "CLAUDE_CONFIG_DIR"
		case "pi":
			key = "PI_CODING_AGENT_DIR"
		}
		if key != "" {
			if dir := os.Getenv(key); dir != "" {
				if !filepath.IsAbs(dir) {
					return "", fmt.Errorf("%s must be an absolute directory", key)
				}
				if s.id == "pi" {
					return filepath.Join(dir, "extensions", filepath.Base(file)), nil
				}
				return filepath.Join(dir, filepath.Base(file)), nil
			}
		}
	}
	return filepath.Join(base, filepath.FromSlash(file)), nil
}

func (s spec) command(shadow bool) string {
	cmd := "fencectl hook " + s.id
	if shadow {
		cmd += " --shadow"
	}
	return cmd
}

func (s spec) mode(command any) string {
	switch command {
	case s.command(false):
		return "enforce"
	case s.command(true):
		return "shadow"
	}
	return ""
}

func piExtension(shadow bool) string {
	if shadow {
		body := strings.Replace(PiExtensionTemplate, `["hook", "pi"]`, `["hook", "pi", "--shadow"]`, 1)
		// A shadow hook must also observe only if the guard cannot start.
		prefix, _, found := strings.Cut(body, "    } catch {")
		if !found {
			return body
		}
		return prefix + "    } catch {\n      return;\n    }\n  });\n}\n"
	}
	return PiExtensionTemplate
}

func ownedPi(data []byte) string {
	switch string(data) {
	case PiExtensionTemplate, legacyPiExtension:
		return "enforce"
	case piExtension(true), strings.Replace(legacyPiExtension, `["hook", "pi"]`, `["hook", "pi", "--shadow"]`, 1):
		return "shadow"
	}
	return ""
}
