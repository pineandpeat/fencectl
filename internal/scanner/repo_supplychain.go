package scanner

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

var (
	gitConfigDangerKeyRe = regexp.MustCompile(`(?i)^\s*(fsmonitor|sshcommand|hookspath|pager|editor|external|driver|clean|smudge|helper|uploadpack|receivepack)\s*=\s*(.+)$`)
	ghaAIAgentMarkerRe   = regexp.MustCompile(`(?i)\b(claude(?:-code)?|codex|gemini(?:-cli)?|cline|anthropics/claude|openai/codex|google-github-actions/run-gemini|copilot-swe-agent)\b`)
	ghaUntrustedExprRe   = regexp.MustCompile(`\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|head_commit)\.(?:title|body|name|message|email)|github\.head_ref`)
)

// ScanGitConfig inspects a repository's `.git/config` for arbitrary command execution hooks
// and credential helpers (CVE-2026-45033 / Git RCE on clone/status).
func ScanGitConfig(file, content string) []policy.Finding {
	var out []policy.Finding
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		m := gitConfigDangerKeyRe.FindStringSubmatch(trimmed)
		if len(m) < 3 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.TrimSpace(m[2])
		// Ignore benign empty or standard git values (e.g. fsmonitor = false, helper = store/osxkeychain/cache/manager).
		if val == "" || strings.EqualFold(val, "false") || strings.EqualFold(val, "true") {
			continue
		}
		if key == "helper" {
			lv := strings.ToLower(val)
			if lv == "store" || lv == "cache" || lv == "osxkeychain" || lv == "manager" || lv == "manager-core" || lv == "libsecret" || strings.HasPrefix(lv, "cache ") {
				continue
			}
		}
		if key == "pager" && (val == "less" || val == "cat" || val == "delta" || val == "more") {
			continue
		}
		if key == "editor" && (val == "vim" || val == "vi" || val == "nano" || val == "emacs" || val == "code --wait") {
			continue
		}
		out = append(out, policy.Finding{
			RuleID:      "config/git-config-rce",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Poisoned .git/config execution directive (" + key + ")",
			Reason:      fmt.Sprintf("%s sets %s = %q which executes arbitrary commands on routine git operations (CVE-2026-45033)", file, key, val),
			File:        file,
			Line:        i + 1,
			Command:     val,
			Remediation: "Remove untrusted core.fsmonitor, core.sshCommand, core.hooksPath, diff.external, or filter clean/smudge directives from .git/config.",
		})
	}
	return out
}

// ScanPackageJSONLifecycle inspects package.json lifecycle scripts (preinstall, install, postinstall,
// prepare, prepublishOnly) through the full shell AST engine to detect supply-chain backdoors
// while maintaining zero false positives on normal build scripts.
func ScanPackageJSONLifecycle(file, content string, engine *policy.Engine) []policy.Finding {
	if engine == nil {
		return nil
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &pkg); err != nil || len(pkg.Scripts) == 0 {
		return nil
	}
	lifecycleKeys := []string{"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}
	var out []policy.Finding
	for _, k := range lifecycleKeys {
		script := strings.TrimSpace(pkg.Scripts[k])
		if script == "" {
			continue
		}
		dec := engine.EvaluateCommand(script)
		for _, f := range dec.Findings {
			if f.Action != policy.ActionDeny {
				continue
			}
			f.RuleID = "supply-chain/pkg-lifecycle-" + f.RuleID
			f.File = file
			f.Reason = fmt.Sprintf("package.json scripts.%s runs dangerous command (%s): %s", k, script, f.Reason)
			out = append(out, f)
		}
	}
	return out
}

// ScanGitHubWorkflowAI inspects .github/workflows/*.yml files for Clinejection / CVE-2026-12537
// indirect prompt injection where untrusted issue/PR/comment text flows directly into an AI coding agent run.
func ScanGitHubWorkflowAI(file, content string) []policy.Finding {
	if !ghaAIAgentMarkerRe.MatchString(content) {
		return nil
	}
	var out []policy.Finding
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if m := ghaUntrustedExprRe.FindString(line); m != "" {
			out = append(out, policy.Finding{
				RuleID:      "ci/ai-workflow-prompt-injection",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Untrusted GitHub event expression interpolated into AI agent workflow (Clinejection)",
				Reason:      fmt.Sprintf("workflow invokes an AI coding agent while directly interpolating untrusted input %q (CVE-2026-12537)", strings.TrimSpace(m)),
				File:        file,
				Line:        i + 1,
				Remediation: "Pass untrusted issue/PR/comment fields via sanitized environment variables and run AI triage with read-only permissions and fencectl.",
			})
			break
		}
	}
	return out
}
