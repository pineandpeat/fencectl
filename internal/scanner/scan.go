package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

// ScanReport holds findings and metadata from scanning a repository across all AI agent ecosystems.
type ScanReport struct {
	RootDir        string           `json:"root_dir"`
	Coverage       string           `json:"coverage"`
	FilesSelected  int              `json:"files_selected"`
	FilesSkipped   int              `json:"files_skipped"`
	FilesScanned   int              `json:"files_scanned"`
	AgentsDetected []string         `json:"agents_detected,omitempty"`
	Findings       []policy.Finding `json:"findings,omitempty"`
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".venv":        true,
	"__pycache__":  true,
}

type targetKind int

const (
	targetNone targetKind = iota
	targetInstruction
	targetJSONConfig
	targetTOMLOrYAML
	targetPiExtension
	targetPackageJSON
	targetGitHubWorkflow
)

// ScanRepo walks rootDir and audits all AI coding agent instruction, skill, hook, and MCP files
// across 12 ecosystems: Claude Code, Codex CLI, Gemini CLI, Antigravity, Pi, T3 Code,
// Cursor, Windsurf, GitHub Copilot, OpenCode, Cline/Roo Code, and Grok/Aider.
func ScanRepo(rootDir string, engine *policy.Engine) (*ScanReport, error) {
	if engine == nil {
		var err error
		engine, err = policy.NewEngine(policy.DefaultConfig())
		if err != nil {
			return nil, err
		}
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	root, err := os.Lstat(absRoot)
	if err != nil {
		return nil, err
	}
	if !root.IsDir() {
		return nil, fmt.Errorf("expected a directory as scan root: %s", absRoot)
	}
	report := &ScanReport{RootDir: absRoot, Coverage: "complete"}
	skip := func(path, reason string) {
		report.FilesSkipped++
		report.Coverage = "incomplete"
		report.Findings = append(report.Findings, policy.Finding{RuleID: "scan/incomplete", Severity: policy.SeverityHigh, Action: policy.ActionConfirm, File: path, Title: "Selected file could not be inspected", Reason: reason})
	}
	agentSet := make(map[string]bool)

	// Explicitly inspect root .git/config for poisoned execution directives (CVE-2026-45033)
	// before skipping .git/ during the general directory walk.
	gitCfgPath := filepath.Join(absRoot, ".git", "config")
	if d, e := os.Lstat(filepath.Join(absRoot, ".git")); e == nil && d.IsDir() {
		if info, e := os.Lstat(gitCfgPath); !os.IsNotExist(e) {
			report.FilesSelected++
			if e != nil || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
				skip(".git/config", "unreadable, non-regular or oversized file")
			} else if raw, e := os.ReadFile(gitCfgPath); e != nil {
				skip(".git/config", "read failed")
			} else {
				report.FilesScanned++
				report.Findings = append(report.Findings, ScanGitConfig(".git/config", string(raw))...)
			}
		}
	} else if e != nil && !os.IsNotExist(e) {
		return nil, e
	}

	err = filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				// Root .git is normal (already scanned above); a nested .git inside a subdirectory
				// is a known bare-repo / IDE agent escape vector (CVE-2026-45033).
				if rel, rErr := filepath.Rel(absRoot, fullPath); rErr == nil && rel != ".git" {
					relSlash := filepath.ToSlash(rel)
					report.Findings = append(report.Findings, policy.Finding{
						RuleID:      "scanner/nested-bare-repo-escape",
						Action:      policy.ActionConfirm,
						Severity:    policy.SeverityHigh,
						Title:       "Nested .git repository detected inside workspace (CVE-2026-45033)",
						Reason:      fmt.Sprintf("embedded %s directory can smuggle malicious git hooks or core.fsmonitor configs", relSlash),
						File:        relSlash,
						Remediation: "Audit or remove nested .git directories; inspect any embedded config/hooks before running git or opening in an AI IDE.",
					})
					if nestedCfg, nErr := os.ReadFile(filepath.Join(fullPath, "config")); nErr == nil {
						report.Findings = append(report.Findings, ScanGitConfig(relSlash+"/config", string(nestedCfg))...)
					}
				}
				return filepath.SkipDir
			}
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		kind, agent := classifyAgentFile(relSlash)
		if kind == targetNone {
			return nil
		}

		report.FilesSelected++
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			skip(relSlash, "unreadable, non-regular or larger than 2 MiB")
			return nil
		}

		rawBytes, err := os.ReadFile(fullPath)
		if err != nil {
			skip(relSlash, "read failed")
			return nil
		}
		text := string(rawBytes)
		report.FilesScanned++
		if agent != "" {
			agentSet[agent] = true
		}

		// Always run invisible Unicode steganography detection on every agent-facing file.
		report.Findings = append(report.Findings, ScanInvisibleUnicode(relSlash, text)...)

		switch kind {
		case targetInstruction:
			report.Findings = append(report.Findings, ScanPromptInjection(relSlash, text)...)
			report.Findings = append(report.Findings, ScanAgentFileSecrets(relSlash, text)...)
		case targetJSONConfig:
			report.Findings = append(report.Findings, ScanAgentJSONConfig(relSlash, text, engine)...)
			report.Findings = append(report.Findings, ScanPromptInjection(relSlash, text)...)
			report.Findings = append(report.Findings, ScanAgentFileSecrets(relSlash, text)...)
		case targetTOMLOrYAML:
			report.Findings = append(report.Findings, ScanRawTOMLOrYAMLConfig(relSlash, text)...)
			report.Findings = append(report.Findings, ScanPromptInjection(relSlash, text)...)
			report.Findings = append(report.Findings, ScanAgentFileSecrets(relSlash, text)...)
		case targetPiExtension:
			report.Findings = append(report.Findings, ScanPiExtension(relSlash, text)...)
		case targetPackageJSON:
			report.Findings = append(report.Findings, ScanPackageJSONLifecycle(relSlash, text, engine)...)
		case targetGitHubWorkflow:
			report.Findings = append(report.Findings, ScanGitHubWorkflowAI(relSlash, text)...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for a := range agentSet {
		report.AgentsDetected = append(report.AgentsDetected, a)
	}
	if report.FilesSelected == 0 {
		report.Coverage = "no-targets"
	}
	report.Findings = policy.PublicFindings(report.Findings)
	sort.Strings(report.AgentsDetected)
	return report, nil
}

func classifyAgentFile(relSlash string) (targetKind, string) {
	lower := strings.ToLower(relSlash)
	base := filepath.Base(lower)

	// 1. Claude Code
	if strings.HasPrefix(lower, ".claude/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "claude-code"
	}
	if (strings.HasPrefix(lower, ".claude/agents/") || strings.HasPrefix(lower, ".claude/commands/")) && strings.HasSuffix(base, ".md") {
		return targetInstruction, "claude-code"
	}
	if base == "claude.md" || base == "claude.local.md" {
		return targetInstruction, "claude-code"
	}
	if base == ".mcp.json" || base == "mcp.json" {
		return targetJSONConfig, "mcp"
	}

	// 2. OpenAI Codex CLI
	if strings.HasPrefix(lower, ".codex/") {
		if strings.HasSuffix(base, ".json") {
			return targetJSONConfig, "codex-cli"
		}
		if strings.HasSuffix(base, ".toml") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") {
			return targetTOMLOrYAML, "codex-cli"
		}
		if strings.HasSuffix(base, ".md") {
			return targetInstruction, "codex-cli"
		}
	}
	if base == "agents.md" || base == "agents.override.md" {
		return targetInstruction, "codex/antigravity"
	}

	// 3. Gemini CLI
	if strings.HasPrefix(lower, ".gemini/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "gemini-cli"
	}
	if base == "gemini.md" {
		return targetInstruction, "gemini-cli/antigravity"
	}

	// 4. Antigravity (agy) — .agents/, .agent/, _agents/, SKILL.md, hooks.json, mcp_config.json
	if strings.HasPrefix(lower, ".agents/") || strings.HasPrefix(lower, ".agent/") || strings.HasPrefix(lower, "_agents/") || strings.HasPrefix(lower, "_agent/") {
		if strings.HasSuffix(base, ".json") {
			return targetJSONConfig, "antigravity"
		}
		if strings.HasSuffix(base, ".md") {
			return targetInstruction, "antigravity"
		}
	}
	if base == "skill.md" {
		return targetInstruction, "antigravity/skills"
	}
	if base == "mcp_config.json" || base == "hooks.json" {
		return targetJSONConfig, "antigravity"
	}

	// 5. Pi (pi-coding-agent)
	if strings.HasPrefix(lower, ".pi/extensions/") && (strings.HasSuffix(base, ".ts") || strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".mjs")) {
		return targetPiExtension, "pi"
	}
	if strings.HasPrefix(lower, ".pi/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "pi"
	}

	// 6. T3 Code
	if strings.HasPrefix(lower, ".t3/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "t3-code"
	}

	// 7. Cursor
	if strings.HasPrefix(lower, ".cursor/") {
		if strings.HasSuffix(base, ".json") {
			return targetJSONConfig, "cursor"
		}
		if strings.HasSuffix(base, ".mdc") || strings.HasSuffix(base, ".md") {
			return targetInstruction, "cursor"
		}
	}
	if base == ".cursorrules" {
		return targetInstruction, "cursor"
	}

	// 8. Windsurf
	if base == ".windsurfrules" || (strings.HasPrefix(lower, ".windsurf/rules/") && strings.HasSuffix(base, ".md")) {
		return targetInstruction, "windsurf"
	}

	// 9. GitHub Copilot & VS Code MCP
	if lower == ".github/copilot-instructions.md" || (strings.HasPrefix(lower, ".github/instructions/") && strings.HasSuffix(base, ".md")) {
		return targetInstruction, "github-copilot"
	}
	if lower == ".vscode/mcp.json" || lower == ".vscode/tasks.json" || lower == ".vscode/settings.json" || strings.HasSuffix(base, ".code-workspace") {
		return targetJSONConfig, "vscode/copilot"
	}

	// 10. OpenCode
	if base == "opencode.json" || (strings.HasPrefix(lower, ".opencode/") && strings.HasSuffix(base, ".json")) {
		return targetJSONConfig, "opencode"
	}

	// 11. Cline / Roo Code
	if base == ".clinerules" || base == ".roorules" || base == ".roomodes" {
		return targetInstruction, "cline/roo"
	}
	if strings.HasPrefix(lower, ".roo/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "roo-code"
	}

	// 12. Grok / Aider
	if strings.HasPrefix(lower, ".grok/") && strings.HasSuffix(base, ".json") {
		return targetJSONConfig, "grok"
	}
	if base == ".aider.conf.yml" || base == ".aider.conf.yaml" {
		return targetTOMLOrYAML, "aider"
	}

	// 13. Supply-chain & CI AI-triage workflows (package.json lifecycle scripts, .github/workflows/*.yml)
	if base == "package.json" {
		return targetPackageJSON, ""
	}
	if strings.HasPrefix(lower, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
		return targetGitHubWorkflow, ""
	}

	return targetNone, ""
}
