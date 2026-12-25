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
		globalHook string
		method     string
	}{
		{"claude", "Claude Code", []string{"claude"}, []string{".claude"}, []string{".claude/settings.json", "CLAUDE.md"}, filepath.Join(projectDir, ".claude", "settings.json"), filepath.Join(homeDir, ".claude", "settings.json"), "fencectl install claude [--global]"},
		{"codex", "OpenAI Codex CLI", []string{"codex"}, []string{".codex"}, []string{".codex/hooks.json", "AGENTS.md"}, filepath.Join(projectDir, ".codex", "hooks.json"), filepath.Join(homeDir, ".codex", "hooks.json"), "fencectl install codex [--global]"},
		{"gemini", "Gemini CLI", []string{"gemini"}, []string{".gemini"}, []string{".gemini/settings.json", "GEMINI.md"}, filepath.Join(projectDir, ".gemini", "settings.json"), filepath.Join(homeDir, ".gemini", "settings.json"), "fencectl install gemini [--global]"},
		{"antigravity", "Antigravity (agy)", []string{"agy"}, []string{".gemini/config", ".gemini/antigravity"}, []string{".agents", ".agent", "hooks.json"}, filepath.Join(projectDir, ".agents", "hooks.json"), filepath.Join(homeDir, ".gemini", "antigravity", "hooks.json"), "fencectl install antigravity [--global]"},
		{"pi", "Pi (pi-coding-agent)", []string{"pi"}, []string{".pi"}, []string{".pi/extensions"}, filepath.Join(projectDir, ".pi", "extensions", "fencectl-guard.ts"), filepath.Join(homeDir, ".pi", "extensions", "fencectl-guard.ts"), "fencectl install pi [--global]"},
		{"t3-code", "T3 Code", []string{"t3", "t3-code"}, []string{".t3"}, []string{".t3"}, filepath.Join(homeDir, ".t3", "userdata", "settings.json"), "", "fencectl mcp-proxy --sandbox (wrap MCP servers in T3 Settings)"},
		{"cursor", "Cursor", []string{"cursor"}, []string{".cursor"}, []string{".cursor/hooks.json", ".cursorrules"}, filepath.Join(projectDir, ".cursor", "hooks.json"), filepath.Join(homeDir, ".cursor", "hooks.json"), "fencectl install cursor [--global]"},
		{"windsurf", "Windsurf", []string{"windsurf"}, []string{".codeium/windsurf"}, []string{".windsurfrules", ".windsurf"}, filepath.Join(homeDir, ".codeium", "windsurf", "mcp_config.json"), "", "fencectl mcp-proxy --sandbox + fencectl scan"},
		{"copilot", "GitHub Copilot / VS Code", []string{"gh"}, []string{".vscode"}, []string{".github/copilot-instructions.md", ".vscode/mcp.json"}, filepath.Join(projectDir, ".vscode", "mcp.json"), "", "fencectl mcp-proxy --sandbox + GitHub Action"},
		{"opencode", "OpenCode", []string{"opencode"}, []string{".config/opencode"}, []string{"opencode.json", ".opencode"}, filepath.Join(projectDir, "opencode.json"), "", "fencectl mcp-proxy --sandbox + fencectl exec"},
		{"cline-roo", "Cline / Roo Code", nil, nil, []string{".clinerules", ".roorules", ".roo/mcp.json"}, filepath.Join(projectDir, ".roo", "mcp.json"), "", "fencectl mcp-proxy --sandbox + fencectl scan"},
		{"grok-aider", "Grok Build / Aider", []string{"grok", "aider"}, []string{".grok"}, []string{".grok", ".aider.conf.yml"}, filepath.Join(projectDir, ".git", "hooks", "pre-commit"), "", "fencectl install git-hook + fencectl exec"},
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

		protected := fileContainsFencectl(s.hookConfig) || fileContainsFencectl(s.globalHook)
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

// InstallGlobal writes or safely merges fencectl hooks into the user's global home config directories
// (~/.claude/settings.json, ~/.codex/hooks.json, ~/.gemini/settings.json, ~/.gemini/antigravity/hooks.json,
// ~/.cursor/hooks.json, ~/.pi/extensions/fencectl-guard.ts) so every repository is protected automatically.
func InstallGlobal(target, homeDir string) ([]string, error) {
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil || homeDir == "" {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
	}
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "all" {
		var written []string
		for _, sub := range []string{"claude", "codex", "gemini", "antigravity", "cursor", "pi"} {
			files, err := InstallGlobal(sub, homeDir)
			if err != nil {
				return written, err
			}
			written = append(written, files...)
		}
		return written, nil
	}

	switch t {
	case "claude":
		p := filepath.Join(homeDir, ".claude", "settings.json")
		err := mergeHookJSON(p, "PreToolUse", "Bash|Read|Write|Edit|MultiEdit|WebFetch", "fencectl hook claude")
		return []string{p}, err
	case "codex":
		p := filepath.Join(homeDir, ".codex", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "bash|shell|read_file|write_file|edit_file|web_fetch", "fencectl hook codex")
		return []string{p}, err
	case "gemini":
		p := filepath.Join(homeDir, ".gemini", "settings.json")
		err := mergeHookJSON(p, "BeforeTool", "run_shell_command|read_file|write_file|replace|web_fetch", "fencectl hook gemini")
		return []string{p}, err
	case "antigravity", "agy":
		p := filepath.Join(homeDir, ".gemini", "antigravity", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "run_command|read_file|write_file|edit_file|read_url_content", "fencectl hook antigravity")
		return []string{p}, err
	case "cursor":
		p := filepath.Join(homeDir, ".cursor", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "bash|shell|read|write|edit|web_fetch", "fencectl hook cursor")
		return []string{p}, err
	case "pi":
		p := filepath.Join(homeDir, ".pi", "extensions", "fencectl-guard.ts")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(PiExtensionTemplate), 0o644); err != nil {
			return nil, err
		}
		return []string{p}, nil
	default:
		return nil, fmt.Errorf("unknown global install target %q (supported: claude, codex, gemini, antigravity, cursor, pi, all)", target)
	}
}

// Uninstall cleanly removes only fencectl-managed hook entries (preserving all unrelated user settings
// and hooks) from either projectDir or global homeDir.
func Uninstall(target, projectDir string, global bool, homeDir string) ([]string, error) {
	baseDir := projectDir
	if global {
		if homeDir == "" {
			var err error
			homeDir, err = os.UserHomeDir()
			if err != nil || homeDir == "" {
				return nil, fmt.Errorf("resolve home directory: %w", err)
			}
		}
		baseDir = homeDir
	} else if baseDir == "" {
		baseDir = "."
	}

	t := strings.ToLower(strings.TrimSpace(target))
	if t == "all" {
		subs := []string{"claude", "codex", "gemini", "antigravity", "cursor", "pi"}
		if !global {
			subs = append(subs, "git-hook")
		}
		var modified []string
		for _, sub := range subs {
			files, err := Uninstall(sub, projectDir, global, homeDir)
			if err != nil {
				return modified, err
			}
			modified = append(modified, files...)
		}
		return modified, nil
	}

	switch t {
	case "claude":
		p := filepath.Join(baseDir, ".claude", "settings.json")
		return removeHookJSONIfChanged(p, "PreToolUse", "fencectl hook claude")
	case "codex":
		p := filepath.Join(baseDir, ".codex", "hooks.json")
		return removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook codex")
	case "gemini":
		p := filepath.Join(baseDir, ".gemini", "settings.json")
		return removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook gemini")
	case "antigravity", "agy":
		p := filepath.Join(baseDir, ".agents", "hooks.json")
		if global {
			p = filepath.Join(baseDir, ".gemini", "antigravity", "hooks.json")
		}
		return removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook antigravity")
	case "cursor":
		p := filepath.Join(baseDir, ".cursor", "hooks.json")
		return removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook cursor")
	case "pi":
		p := filepath.Join(baseDir, ".pi", "extensions", "fencectl-guard.ts")
		if _, err := os.Stat(p); err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
		return []string{p}, nil
	case "git-hook":
		if global {
			return nil, nil
		}
		p := filepath.Join(baseDir, ".git", "hooks", "pre-commit")
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		if !strings.Contains(string(raw), "Installed by fencectl") {
			return nil, nil
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
		return []string{p}, nil
	default:
		return nil, fmt.Errorf("unknown uninstall target %q (supported: claude, codex, gemini, antigravity, cursor, pi, git-hook, all)", target)
	}
}

func removeHookJSONIfChanged(filePath, eventName, command string) ([]string, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("existing %s is not valid JSON: %w", filePath, err)
	}
	hooksObj, ok := root["hooks"].(map[string]any)
	if !ok {
		return nil, nil
	}
	existingList, ok := hooksObj[eventName].([]any)
	if !ok {
		return nil, nil
	}
	kept := make([]any, 0, len(existingList))
	removed := false
	for _, item := range existingList {
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), command) {
			removed = true
			continue
		}
		kept = append(kept, item)
	}
	if !removed {
		return nil, nil
	}
	if len(kept) == 0 {
		delete(hooksObj, eventName)
	} else {
		hooksObj[eventName] = kept
	}
	if len(hooksObj) == 0 {
		delete(root, "hooks")
	}
	if err := writeFormattedJSON(filePath, root); err != nil {
		return nil, err
	}
	return []string{filePath}, nil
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
