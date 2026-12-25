package agents

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AgentInfo describes a supported AI coding agent and its honest, tiered protection state.
// Status differentiates static configuration from trust/enablement and observed runtime execution:
//   - "unconfigured": no fencectl hook/config present
//   - "misconfigured": fencectl referenced under wrong/legacy event, invalid JSON, or disabled in config.toml
//   - "configured": valid official hook config present (may still require agent UI trust approval)
//   - "verified": valid config present AND real hook execution observed in audit.jsonl
type AgentInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Installed     bool   `json:"installed"`
	ConfigPath    string `json:"config_path,omitempty"`
	Status        string `json:"status"`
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
}

const (
	gitHookManagedMarker = "# fencectl-managed-pre-commit"
	gitHookBackupSuffix  = ".fencectl-backup"

	claudeHookEvent   = "PreToolUse"
	claudeHookMatcher = "Bash|Read|Write|Edit|MultiEdit|WebFetch"

	// Official OpenAI Codex CLI Hooks contract: PreToolUse with Bash + apply_patch matchers.
	codexHookEvent   = "PreToolUse"
	codexHookMatcher = "Bash|apply_patch|Edit|Write|Read|WebFetch"
)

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
# fencectl-managed-pre-commit
# Installed by fencectl — blocks secrets, test tampering, security regressions, and unapproved AI config/skill drift.
if [ -f ".fencectl.config.lock" ]; then
  fencectl lock --verify || exit $?
fi
fencectl diff-gate --staged || exit $?
`

// GitPreCommitChainedScript runs fencectl gates first, then chains the user's preserved pre-existing pre-commit hook.
const GitPreCommitChainedScript = `#!/bin/sh
# fencectl-managed-pre-commit (chains pre-existing hook at pre-commit.fencectl-backup)
# Installed by fencectl — blocks secrets, test tampering, security regressions, and unapproved AI config/skill drift.
if [ -f ".fencectl.config.lock" ]; then
  fencectl lock --verify || exit $?
fi
fencectl diff-gate --staged || exit $?
BACKUP_HOOK="$(dirname "$0")/pre-commit.fencectl-backup"
if [ -x "$BACKUP_HOOK" ]; then
  exec "$BACKUP_HOOK" "$@"
fi
`

// DetectAll probes the local machine and project directory for all 12 supported AI coding agent ecosystems
// and distinguishes unconfigured, misconfigured, configured, and runtime-verified hook states.
func DetectAll(homeDir, projectDir string) []AgentInfo {
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	verifiedDialects := observedHookDialects(filepath.Join(homeDir, ".fencectl", "audit.jsonl"))

	specs := []struct {
		id         string
		name       string
		binaries   []string
		homePaths  []string
		projPaths  []string
		hookConfig string
		globalHook string
		hookEvent  string
		legacyEvt  string
		cmdPrefix  string
		method     string
	}{
		{"claude", "Claude Code", []string{"claude"}, []string{".claude"}, []string{".claude/settings.json", "CLAUDE.md"}, filepath.Join(projectDir, ".claude", "settings.json"), filepath.Join(homeDir, ".claude", "settings.json"), claudeHookEvent, "", "fencectl hook claude", "fencectl install claude [--global] [--shadow]"},
		{"codex", "OpenAI Codex CLI", []string{"codex"}, []string{".codex"}, []string{".codex/hooks.json", "AGENTS.md"}, filepath.Join(projectDir, ".codex", "hooks.json"), filepath.Join(homeDir, ".codex", "hooks.json"), codexHookEvent, "BeforeTool", "fencectl hook codex", "fencectl install codex [--global] [--shadow]"},
		{"gemini", "Gemini CLI", []string{"gemini"}, []string{".gemini"}, []string{".gemini/settings.json", "GEMINI.md"}, filepath.Join(projectDir, ".gemini", "settings.json"), filepath.Join(homeDir, ".gemini", "settings.json"), "BeforeTool", "", "fencectl hook gemini", "fencectl install gemini [--global] [--shadow]"},
		{"antigravity", "Antigravity (agy)", []string{"agy"}, []string{".gemini/config", ".gemini/antigravity"}, []string{".agents", ".agent", "hooks.json"}, filepath.Join(projectDir, ".agents", "hooks.json"), filepath.Join(homeDir, ".gemini", "antigravity", "hooks.json"), "BeforeTool", "", "fencectl hook antigravity", "fencectl install antigravity [--global] [--shadow]"},
		{"pi", "Pi (pi-coding-agent)", []string{"pi"}, []string{".pi"}, []string{".pi/extensions"}, filepath.Join(projectDir, ".pi", "extensions", "fencectl-guard.ts"), filepath.Join(homeDir, ".pi", "extensions", "fencectl-guard.ts"), "", "", "fencectl hook pi", "fencectl install pi [--global]"},
		{"t3-code", "T3 Code", []string{"t3", "t3-code"}, []string{".t3"}, []string{".t3"}, filepath.Join(homeDir, ".t3", "userdata", "settings.json"), "", "", "", "fencectl", "fencectl mcp-proxy --sandbox (wrap MCP servers in T3 Settings)"},
		{"cursor", "Cursor", []string{"cursor"}, []string{".cursor"}, []string{".cursor/hooks.json", ".cursorrules"}, filepath.Join(projectDir, ".cursor", "hooks.json"), filepath.Join(homeDir, ".cursor", "hooks.json"), "BeforeTool", "", "fencectl hook cursor", "fencectl install cursor [--global] [--shadow]"},
		{"windsurf", "Windsurf", []string{"windsurf"}, []string{".codeium/windsurf"}, []string{".windsurfrules", ".windsurf"}, filepath.Join(homeDir, ".codeium", "windsurf", "mcp_config.json"), "", "", "", "fencectl", "fencectl mcp-proxy --sandbox + fencectl scan"},
		{"copilot", "GitHub Copilot / VS Code", []string{"gh"}, []string{".vscode"}, []string{".github/copilot-instructions.md", ".vscode/mcp.json"}, filepath.Join(projectDir, ".vscode", "mcp.json"), "", "", "", "fencectl", "fencectl mcp-proxy --sandbox + GitHub Action"},
		{"opencode", "OpenCode", []string{"opencode"}, []string{".config/opencode"}, []string{"opencode.json", ".opencode"}, filepath.Join(projectDir, "opencode.json"), "", "", "", "fencectl", "fencectl mcp-proxy --sandbox + fencectl exec"},
		{"cline-roo", "Cline / Roo Code", nil, nil, []string{".clinerules", ".roorules", ".roo/mcp.json"}, filepath.Join(projectDir, ".roo", "mcp.json"), "", "", "", "fencectl", "fencectl mcp-proxy --sandbox + fencectl scan"},
		{"grok-aider", "Grok Build / Aider", []string{"grok", "aider"}, []string{".grok"}, []string{".grok", ".aider.conf.yml"}, filepath.Join(projectDir, ".git", "hooks", "pre-commit"), "", "", "", "fencectl", "fencectl install git-hook + fencectl exec"},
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

		info := AgentInfo{
			ID:            s.id,
			Name:          s.name,
			Installed:     installed,
			ConfigPath:    s.hookConfig,
			Status:        "unconfigured",
			Trusted:       "unknown",
			InstallMethod: s.method,
		}

		if s.hookEvent != "" {
			st, detail := inspectHookConfigStatus([]string{s.hookConfig, s.globalHook}, s.hookEvent, s.legacyEvt, s.cmdPrefix)
			info.Status = st
			info.StatusDetail = detail
			if st == "configured" {
				info.Configured = true
				info.Protected = true
				info.Trusted = "local-config"
			}
			if s.id == "codex" && info.Configured {
				if codexHooksDisabled(homeDir, projectDir) {
					info.Status = "misconfigured"
					info.Configured = false
					info.Protected = false
					info.Trusted = "disabled"
					info.StatusDetail = "Codex hooks disabled in config.toml ([features] hooks = false)"
				} else {
					info.Trusted = "requires-trust"
					info.StatusDetail = "PreToolUse configured; confirm hook trust in Codex via /hooks"
				}
			}
		} else {
			if fileContainsFencectl(s.hookConfig) || fileContainsFencectl(s.globalHook) {
				info.Status = "configured"
				info.Configured = true
				info.Protected = true
				info.Trusted = "local-config"
			}
		}

		if info.Configured && verifiedDialects[s.id] {
			info.Verified = true
			info.Status = "verified"
			if s.id == "codex" {
				info.Trusted = "verified-runtime"
				info.StatusDetail = "PreToolUse hook execution observed in audit.jsonl"
			}
		}

		out = append(out, info)
	}
	return out
}

// Install writes or safely merges a fencectl hook/extension configuration for target in projectDir.
// Targets: claude, codex, gemini, antigravity, cursor, pi, git-hook, all.
func Install(target, projectDir string) ([]string, error) {
	return InstallWithOptions(target, projectDir, "", InstallOptions{Global: false})
}

// InstallGlobal writes or safely merges fencectl hooks into the user's global home config directories.
func InstallGlobal(target, homeDir string) ([]string, error) {
	return InstallWithOptions(target, "", homeDir, InstallOptions{Global: true})
}

// InstallWithOptions writes or safely merges fencectl hooks with explicit global & shadow options.
// Never overwrites pre-existing user git pre-commit hooks: backs them up and chains them automatically.
func InstallWithOptions(target, projectDir, homeDir string, opts InstallOptions) ([]string, error) {
	baseDir := projectDir
	if opts.Global {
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
		var written []string
		for _, sub := range []string{"claude", "codex", "gemini", "antigravity", "cursor", "pi"} {
			files, err := InstallWithOptions(sub, projectDir, homeDir, opts)
			if err != nil {
				return written, err
			}
			written = append(written, files...)
		}
		if !opts.Global {
			if _, err := os.Stat(filepath.Join(baseDir, ".git")); err == nil {
				files, err := InstallWithOptions("git-hook", projectDir, homeDir, opts)
				if err != nil {
					return written, err
				}
				written = append(written, files...)
			}
		}
		return written, nil
	}

	hookCmd := func(dialect string) string {
		if opts.Shadow {
			return "fencectl hook " + dialect + " --shadow"
		}
		return "fencectl hook " + dialect
	}

	switch t {
	case "claude":
		p := filepath.Join(baseDir, ".claude", "settings.json")
		err := mergeHookJSON(p, claudeHookEvent, claudeHookMatcher, "fencectl hook claude", hookCmd("claude"))
		return []string{p}, err
	case "codex":
		p := filepath.Join(baseDir, ".codex", "hooks.json")
		// Cleanly migrate any legacy v1.0-v1.3.0 BeforeTool entries to official PreToolUse.
		_, _ = removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook codex")
		err := mergeHookJSON(p, codexHookEvent, codexHookMatcher, "fencectl hook codex", hookCmd("codex"))
		return []string{p}, err
	case "gemini":
		p := filepath.Join(baseDir, ".gemini", "settings.json")
		err := mergeHookJSON(p, "BeforeTool", "run_shell_command|read_file|write_file|replace|web_fetch", "fencectl hook gemini", hookCmd("gemini"))
		return []string{p}, err
	case "antigravity", "agy":
		p := filepath.Join(baseDir, ".agents", "hooks.json")
		if opts.Global {
			p = filepath.Join(baseDir, ".gemini", "antigravity", "hooks.json")
		}
		err := mergeHookJSON(p, "BeforeTool", "run_command|read_file|write_file|edit_file|read_url_content", "fencectl hook antigravity", hookCmd("antigravity"))
		return []string{p}, err
	case "cursor":
		p := filepath.Join(baseDir, ".cursor", "hooks.json")
		err := mergeHookJSON(p, "BeforeTool", "bash|shell|read|write|edit|web_fetch", "fencectl hook cursor", hookCmd("cursor"))
		return []string{p}, err
	case "pi":
		p := filepath.Join(baseDir, ".pi", "extensions", "fencectl-guard.ts")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		content := PiExtensionTemplate
		if opts.Shadow {
			content = strings.Replace(content, `["hook", "pi"]`, `["hook", "pi", "--shadow"]`, 1)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return nil, err
		}
		return []string{p}, nil
	case "git-hook":
		if opts.Global {
			return nil, fmt.Errorf("git-hook is project-scoped; omit --global and pass --dir <repo>")
		}
		return installGitPreCommitLossless(baseDir)
	default:
		if opts.Global {
			return nil, fmt.Errorf("unknown global install target %q (supported: claude, codex, gemini, antigravity, cursor, pi, all)", target)
		}
		return nil, fmt.Errorf("unknown install target %q (supported: claude, codex, gemini, antigravity, cursor, pi, git-hook, all)", target)
	}
}

func installGitPreCommitLossless(projectDir string) ([]string, error) {
	if customHooks := detectCustomGitHooksPath(projectDir); customHooks != "" {
		return nil, fmt.Errorf("repository configures custom core.hooksPath=%q; refusing to write unused .git/hooks/pre-commit (add `fencectl diff-gate --staged` to %s/pre-commit manually)", customHooks, customHooks)
	}
	hooksDir := filepath.Join(projectDir, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return nil, err
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	backupPath := hookPath + gitHookBackupSuffix

	existing, err := os.ReadFile(hookPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read existing %s: %w", hookPath, err)
	}

	hasBackup := false
	if _, bErr := os.Stat(backupPath); bErr == nil {
		hasBackup = true
	}

	if err == nil && len(existing) > 0 && !isFencectlManagedGitHook(string(existing)) {
		// Preserve user's existing pre-commit hook losslessly before writing our chaining wrapper.
		if !hasBackup {
			if err := os.WriteFile(backupPath, existing, 0o755); err != nil {
				return nil, fmt.Errorf("backup existing pre-commit hook to %s: %w", backupPath, err)
			}
			hasBackup = true
		}
	}

	script := GitPreCommitScript
	if hasBackup {
		script = GitPreCommitChainedScript
	}
	if err := os.WriteFile(hookPath, []byte(script), 0o755); err != nil {
		return nil, err
	}
	if hasBackup {
		return []string{hookPath, backupPath + " (preserved existing hook)"}, nil
	}
	return []string{hookPath}, nil
}

// Uninstall cleanly removes only fencectl-managed hook entries (preserving all unrelated user settings
// and hooks, and restoring any backed-up user git pre-commit hook byte-for-byte).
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
		return removeHookJSONIfChanged(p, claudeHookEvent, "fencectl hook claude")
	case "codex":
		p := filepath.Join(baseDir, ".codex", "hooks.json")
		m1, err := removeHookJSONIfChanged(p, codexHookEvent, "fencectl hook codex")
		if err != nil {
			return nil, err
		}
		m2, err := removeHookJSONIfChanged(p, "BeforeTool", "fencectl hook codex")
		if err != nil {
			return nil, err
		}
		if len(m1) > 0 {
			return m1, nil
		}
		return m2, nil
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
		return uninstallGitPreCommitLossless(baseDir)
	default:
		return nil, fmt.Errorf("unknown uninstall target %q (supported: claude, codex, gemini, antigravity, cursor, pi, git-hook, all)", target)
	}
}

func uninstallGitPreCommitLossless(projectDir string) ([]string, error) {
	hookPath := filepath.Join(projectDir, ".git", "hooks", "pre-commit")
	backupPath := hookPath + gitHookBackupSuffix

	raw, err := os.ReadFile(hookPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !isFencectlManagedGitHook(string(raw)) {
		return nil, nil
	}

	if backupRaw, bErr := os.ReadFile(backupPath); bErr == nil {
		if err := os.WriteFile(hookPath, backupRaw, 0o755); err != nil {
			return nil, fmt.Errorf("restore backed-up pre-commit hook: %w", err)
		}
		_ = os.Remove(backupPath)
		return []string{hookPath + " (restored original user hook)"}, nil
	}

	if err := os.Remove(hookPath); err != nil {
		return nil, err
	}
	return []string{hookPath}, nil
}

func isFencectlManagedGitHook(content string) bool {
	return strings.Contains(content, gitHookManagedMarker) || strings.Contains(content, "Installed by fencectl")
}

func detectCustomGitHooksPath(projectDir string) string {
	raw, err := os.ReadFile(filepath.Join(projectDir, ".git", "config"))
	if err != nil {
		return ""
	}
	inCore := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inCore = strings.EqualFold(trimmed, "[core]")
			continue
		}
		if !inCore {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			if strings.EqualFold(strings.TrimSpace(k), "hookspath") {
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				if val != "" && val != ".git/hooks" {
					return val
				}
			}
		}
	}
	return ""
}

func inspectHookConfigStatus(paths []string, expectedEvent, legacyEvent, cmdPrefix string) (string, string) {
	foundLegacy := false
	foundCorrupt := false
	for _, p := range paths {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		var root map[string]any
		if err := json.Unmarshal(raw, &root); err != nil {
			if strings.Contains(string(raw), "fencectl") {
				foundCorrupt = true
			}
			continue
		}
		hooksObj, ok := root["hooks"].(map[string]any)
		if !ok {
			continue
		}
		if hookListContainsPrefix(hooksObj[expectedEvent], cmdPrefix) {
			return "configured", expectedEvent + " configured in " + p
		}
		if legacyEvent != "" && hookListContainsPrefix(hooksObj[legacyEvent], cmdPrefix) {
			foundLegacy = true
		}
	}
	if foundLegacy {
		return "misconfigured", fmt.Sprintf("legacy %q event found; run `fencectl install` to migrate to %q", legacyEvent, expectedEvent)
	}
	if foundCorrupt {
		return "misconfigured", "hook config file is invalid JSON"
	}
	return "unconfigured", ""
}

func hookListContainsPrefix(v any, cmdPrefix string) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), cmdPrefix) {
			return true
		}
	}
	return false
}

func codexHooksDisabled(homeDir, projectDir string) bool {
	candidates := []string{
		filepath.Join(homeDir, ".codex", "config.toml"),
		filepath.Join(projectDir, ".codex", "config.toml"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		inFeatures := false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if idx := strings.Index(trimmed, "#"); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[:idx])
			}
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "[") {
				inFeatures = strings.EqualFold(trimmed, "[features]")
				continue
			}
			if !inFeatures {
				continue
			}
			if k, v, ok := strings.Cut(trimmed, "="); ok {
				lk := strings.ToLower(strings.TrimSpace(k))
				lv := strings.ToLower(strings.TrimSpace(v))
				if (lk == "hooks" || lk == "codex_hooks") && lv == "false" {
					return true
				}
			}
		}
	}
	return false
}

func observedHookDialects(auditPath string) map[string]bool {
	out := make(map[string]bool)
	f, err := os.Open(auditPath)
	if err != nil {
		return out
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var row struct {
			Source string `json:"source"`
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			continue
		}
		src := strings.ToLower(strings.TrimSpace(row.Source))
		if strings.HasPrefix(src, "hook:shadow:") {
			rest := strings.TrimPrefix(src, "hook:shadow:")
			if dialect, _, ok := strings.Cut(rest, ":"); ok && dialect != "" {
				out[dialect] = true
			}
		} else if strings.HasPrefix(src, "hook:") {
			rest := strings.TrimPrefix(src, "hook:")
			if dialect, _, ok := strings.Cut(rest, ":"); ok && dialect != "" {
				out[dialect] = true
			}
		}
	}
	return out
}

func removeHookJSONIfChanged(filePath, eventName, cmdPrefix string) ([]string, error) {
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
		if strings.Contains(string(b), cmdPrefix) {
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

func mergeHookJSON(filePath, eventName, matcher, cmdPrefix, command string) error {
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
	// Replace any existing fencectl entry for this agent in place so toggling --shadow or upgrading matcher is idempotent.
	for i, item := range existingList {
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), cmdPrefix) {
			existingList[i] = entry
			hooksObj[eventName] = existingList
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
