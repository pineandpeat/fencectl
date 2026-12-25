package agents

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AgentInfo describes a supported AI coding agent and its detection status on the host/workspace.
type AgentInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Installed     bool   `json:"installed"`
	ConfigPath    string `json:"config_path,omitempty"`
	Protected     bool   `json:"protected"`
	InstallMethod string `json:"install_method"`
}

// PiExtensionTemplate is the thin TypeScript extension that delegates Pi `tool_call` events to `fencectl hook pi`.
const PiExtensionTemplate = `import { execFileSync } from "node:child_process";

interface ToolCallEvent {
  toolName: string;
  input: Record<string, unknown>;
}

interface ExtensionContext {
  ui?: { notify?: (message: string, level?: string) => void };
}

interface ExtensionAPI {
  on: (
    event: "tool_call",
    handler: (event: ToolCallEvent, ctx: ExtensionContext) => Promise<{ block?: boolean; reason?: string; terminate?: boolean } | void>,
  ) => void;
}

export default function fencectlGuard(pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => {
    try {
      const stdout = execFileSync("fencectl", ["hook", "pi"], {
        input: JSON.stringify({ toolName: event.toolName, input: event.input }),
        encoding: "utf8",
        timeout: 5000,
      });
      const res = JSON.parse(stdout) as { block?: boolean; reason?: string; terminate?: boolean };
      if (res.block) {
        ctx.ui?.notify?.(res.reason ?? "Blocked by fencectl", "error");
        return { block: true, reason: res.reason ?? "Blocked by fencectl", terminate: Boolean(res.terminate) };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      ctx.ui?.notify?.("fencectl fail-closed block: " + msg, "error");
      return { block: true, reason: "fencectl fail-closed error: " + msg, terminate: false };
    }
  });
}
`

// GitPreCommitScript runs `fencectl diff-gate --staged` (and verifies `.fencectl.config.lock` when present) before every commit.
const GitPreCommitScript = `#!/bin/sh
# Installed by fencectl — blocks secrets, test tampering, security regressions, and unapproved AI config/skill drift.
if [ -f ".fencectl.config.lock" ]; then
  fencectl lock --verify || exit $?
fi
exec fencectl diff-gate --staged
`

// DetectAll probes the local machine and project directory for all 12 supported AI coding agent ecosystems.
func DetectAll(homeDir, projectDir string) []AgentInfo {
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}

	specs := []struct {
		id         string
		name       string
		binaries   []string
		homePaths  []string
		projPaths  []string
		hookConfig string
		method     string
	}{
		{"claude", "Claude Code", []string{"claude"}, []string{".claude"}, []string{".claude/settings.json", "CLAUDE.md"}, filepath.Join(projectDir, ".claude", "settings.json"), "fencectl install claude"},
		{"codex", "OpenAI Codex CLI", []string{"codex"}, []string{".codex"}, []string{".codex/hooks.json", "AGENTS.md"}, filepath.Join(projectDir, ".codex", "hooks.json"), "fencectl install codex"},
		{"gemini", "Gemini CLI", []string{"gemini"}, []string{".gemini"}, []string{".gemini/settings.json", "GEMINI.md"}, filepath.Join(projectDir, ".gemini", "settings.json"), "fencectl install gemini"},
		{"antigravity", "Antigravity (agy)", []string{"agy"}, []string{".gemini/config", ".gemini/antigravity"}, []string{".agents", ".agent", "hooks.json"}, filepath.Join(projectDir, ".agents", "hooks.json"), "fencectl install antigravity"},
		{"pi", "Pi (pi-coding-agent)", []string{"pi"}, []string{".pi"}, []string{".pi/extensions"}, filepath.Join(projectDir, ".pi", "extensions", "fencectl-guard.ts"), "fencectl install pi"},
		{"t3-code", "T3 Code", []string{"t3", "t3-code"}, []string{".t3"}, []string{".t3"}, filepath.Join(homeDir, ".t3", "userdata", "settings.json"), "fencectl mcp-proxy (wrap MCP servers in T3 Settings)"},
		{"cursor", "Cursor", []string{"cursor"}, []string{".cursor"}, []string{".cursor/hooks.json", ".cursorrules"}, filepath.Join(projectDir, ".cursor", "hooks.json"), "fencectl install cursor"},
		{"windsurf", "Windsurf", []string{"windsurf"}, []string{".codeium/windsurf"}, []string{".windsurfrules", ".windsurf"}, filepath.Join(homeDir, ".codeium", "windsurf", "mcp_config.json"), "fencectl mcp-proxy + fencectl scan"},
		{"copilot", "GitHub Copilot / VS Code", []string{"gh"}, []string{".vscode"}, []string{".github/copilot-instructions.md", ".vscode/mcp.json"}, filepath.Join(projectDir, ".vscode", "mcp.json"), "fencectl mcp-proxy + GitHub Action"},
		{"opencode", "OpenCode", []string{"opencode"}, []string{".config/opencode"}, []string{"opencode.json", ".opencode"}, filepath.Join(projectDir, "opencode.json"), "fencectl mcp-proxy + fencectl exec"},
		{"cline-roo", "Cline / Roo Code", nil, nil, []string{".clinerules", ".roorules", ".roo/mcp.json"}, filepath.Join(projectDir, ".roo", "mcp.json"), "fencectl mcp-proxy + fencectl scan"},
		{"grok-aider", "Grok Build / Aider", []string{"grok", "aider"}, []string{".grok"}, []string{".grok", ".aider.conf.yml"}, filepath.Join(projectDir, ".git", "hooks", "pre-commit"), "fencectl install git-hook + fencectl exec"},
	}

	var out []AgentInfo
	for _, s := range specs {
		installed := false
		for _, bin := range s.binaries {
			if _, err := exec.LookPath(bin); err == nil {
				installed = true
				break
			}
		}
		if !installed {
			for _, hp := range s.homePaths {
				if _, err := os.Stat(filepath.Join(homeDir, hp)); err == nil {
					installed = true
					break
				}
			}
		}
		if !installed && projectDir != "" {
			for _, pp := range s.projPaths {
				if _, err := os.Stat(filepath.Join(projectDir, pp)); err == nil {
					installed = true
					break
				}
			}
		}

		protected := fileContainsFencectl(s.hookConfig)
		out = append(out, AgentInfo{
			ID:            s.id,
			Name:          s.name,
			Installed:     installed,
			ConfigPath:    s.hookConfig,
			Protected:     protected,
			InstallMethod: s.method,
		})
	}
	return out
}

// Install writes or safely merges a fencectl hook/extension configuration for the requested target in projectDir.
// Targets: claude, codex, gemini, antigravity, cursor, pi, git-hook, all.
func Install(target, projectDir string) ([]string, error) {
	if projectDir == "" {
		projectDir = "."
	}
	t := strings.ToLower(strings.TrimSpace(target))

	if t == "all" {
		var written []string
		for _, sub := range []string{"claude", "codex", "gemini", "antigravity", "cursor", "pi"} {
			files, err := Install(sub, projectDir)
			if err != nil {
				return written, err
			}
			written = append(written, files...)
		}
		if _, err := os.Stat(filepath.Join(projectDir, ".git")); err == nil {
			files, err := Install("git-hook", projectDir)
			if err != nil {
				return written, err
			}
			written = append(written, files...)
		}
		return written, nil
	}

	switch t {
	case "claude":
		p := filepath.Join(projectDir, ".claude", "settings.json")
		err := mergeHookJSON(p, "PreToolUse", "Bash|Read|Write|Edit|MultiEdit|WebFetch", "fencectl hook claude")
		return []string{p}, err
	case "codex":
		p := filepath.Join(projectDir, ".codex", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "bash|shell|read_file|write_file|edit_file|web_fetch", "fencectl hook codex")
		return []string{p}, err
	case "gemini":
		p := filepath.Join(projectDir, ".gemini", "settings.json")
		err := mergeHookJSON(p, "BeforeTool", "run_shell_command|read_file|write_file|replace|web_fetch", "fencectl hook gemini")
		return []string{p}, err
	case "antigravity", "agy":
		p := filepath.Join(projectDir, ".agents", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "run_command|read_file|write_file|edit_file|read_url_content", "fencectl hook antigravity")
		return []string{p}, err
	case "cursor":
		p := filepath.Join(projectDir, ".cursor", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "bash|shell|read|write|edit|web_fetch", "fencectl hook cursor")
		return []string{p}, err
	case "pi":
		p := filepath.Join(projectDir, ".pi", "extensions", "fencectl-guard.ts")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(PiExtensionTemplate), 0o644); err != nil {
			return nil, err
		}
		return []string{p}, nil
	case "git-hook":
		p := filepath.Join(projectDir, ".git", "hooks", "pre-commit")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(GitPreCommitScript), 0o755); err != nil {
			return nil, err
		}
		return []string{p}, nil
	default:
		return nil, fmt.Errorf("unknown install target %q (supported: claude, codex, gemini, antigravity, cursor, pi, git-hook, all)", target)
	}
}

func mergeHookJSON(filePath, eventName, matcher, command string) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}

	root := make(map[string]any)
	if raw, err := os.ReadFile(filePath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("existing %s is not valid JSON: %w", filePath, err)
		}
	}

	hooksObj, ok := root["hooks"].(map[string]any)
	if !ok {
		hooksObj = make(map[string]any)
		root["hooks"] = hooksObj
	}

	entry := map[string]any{
		"matcher": matcher,
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": command,
			},
		},
	}

	existingList, _ := hooksObj[eventName].([]any)
	// Avoid duplicating if fencectl hook already registered
	for _, item := range existingList {
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), command) {
			return writeFormattedJSON(filePath, root)
		}
	}
	hooksObj[eventName] = append(existingList, entry)
	return writeFormattedJSON(filePath, root)
}

func writeFormattedJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func fileContainsFencectl(path string) bool {
	if path == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), "fencectl")
}
