package scanner

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

var (
	gitConfigDangerKeyRe = regexp.MustCompile(`(?i)^\s*(fsmonitor|sshcommand|hookspath|pager|editor|external|driver|clean|smudge|helper|uploadpack|receivepack|textconv|process|askpass|gitproxy)\s*=\s*(.+)$`)
	gitConfigIncludeRe   = regexp.MustCompile(`(?i)^\s*path\s*=\s*(.+)$`)
	ghaAIAgentMarkerRe   = regexp.MustCompile(`(?i)\b(claude(?:-code)?|codex|gemini(?:-cli)?|cline|anthropics/claude|openai/codex|google-github-actions/run-gemini|copilot-swe-agent)\b`)
	ghaUntrustedExprRe   = regexp.MustCompile(`\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|head_commit)\.(?:title|body|name|message|email)|github\.head_ref)\s*\}\}`)
	ghaBlockScalarRe     = regexp.MustCompile(`^[|>][+-]?\d*[+-]?$`)
)

// ScanGitConfig inspects a repository's `.git/config` for arbitrary command execution hooks,
// external includes, and credential helpers (CVE-2026-45033 / Git RCE on clone/status).
func ScanGitConfig(file, content string) []policy.Finding {
	var out []policy.Finding
	lines := strings.Split(content, "\n")
	inIncludeSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			lowSec := strings.ToLower(trimmed)
			inIncludeSection = strings.HasPrefix(lowSec, "[include]") || strings.HasPrefix(lowSec, "[includeif")
			continue
		}
		if inIncludeSection {
			if im := gitConfigIncludeRe.FindStringSubmatch(trimmed); len(im) >= 2 {
				incPath := strings.TrimSpace(im[1])
				if incPath != "" {
					out = append(out, policy.Finding{
						RuleID:      "config/git-config-include",
						Action:      policy.ActionConfirm,
						Severity:    policy.SeverityHigh,
						Title:       "External config include directive in .git/config",
						Reason:      "This Git configuration includes another file that can change execution settings",
						File:        file,
						Line:        i + 1,
						Remediation: "Audit any [include] / [includeIf] target before running git commands in untrusted repos.",
					})
				}
			}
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
			Reason:      fmt.Sprintf("Git may run the configured %s command during ordinary operations", key),
			File:        file,
			Line:        i + 1,
			Command:     val,
			Remediation: "Remove untrusted core.fsmonitor, core.sshCommand, core.hooksPath, diff.external, or filter clean/smudge directives from .git/config.",
		})
	}
	return out
}

// ScanPackageJSONLifecycle checks selected install and preparation scripts.
func ScanPackageJSONLifecycle(file, content string, engine *policy.Engine) []policy.Finding {
	findings, _ := scanPackage(file, content, engine)
	return findings
}

func scanPackage(file, content string, engine *policy.Engine) ([]policy.Finding, bool) {
	root, err := strictjson.Decode([]byte(strings.TrimPrefix(content, "\xEF\xBB\xBF")))
	if err != nil {
		return nil, false
	}
	raw, has := root["scripts"]
	if !has {
		return nil, true
	}
	scripts, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	complete := true
	lifecycleKeys := []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish", "prepublishOnly"}
	var out []policy.Finding
	for _, k := range lifecycleKeys {
		value, exists := scripts[k]
		if !exists {
			continue
		}
		text, ok := value.(string)
		if !ok || engine == nil {
			complete = false
			continue
		}
		script := strings.TrimSpace(text)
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
			f.Reason = fmt.Sprintf("The %s lifecycle script matched this policy rule", k)
			out = append(out, f)
		}
	}
	return out, complete
}

// ScanGitHubWorkflowAI inspects .github/workflows/*.yml files for Clinejection / CVE-2026-12537
// indirect prompt injection where untrusted issue/PR/comment text is directly interpolated
// inside shell `run:` blocks or AI prompt arguments (ignoring safe `env:` bindings and `if:` checks).
func ScanGitHubWorkflowAI(file, content string) []policy.Finding {
	if !ghaAIAgentMarkerRe.MatchString(content) {
		return nil
	}
	var out []policy.Finding
	lines := strings.Split(content, "\n")
	inDangerBlock := false
	blockIndent := 0

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if inDangerBlock && indent <= blockIndent {
			inDangerBlock = false
		}

		isDangerLine := false
		for _, prefix := range []string{"run:", "- run:", "prompt:", "- prompt:", "direct_prompt:", "- direct_prompt:"} {
			if strings.HasPrefix(trimmed, prefix) {
				isDangerLine = true
				after := strings.TrimSpace(trimmed[len(prefix):])
				if ghaBlockScalarRe.MatchString(after) {
					inDangerBlock = true
					blockIndent = indent
				}
				break
			}
		}

		if !isDangerLine && !inDangerBlock {
			continue
		}

		if m := ghaUntrustedExprRe.FindString(line); m != "" {
			out = append(out, policy.Finding{
				RuleID:      "ci/ai-workflow-prompt-injection",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Untrusted GitHub event expression interpolated into AI agent workflow (Clinejection)",
				Reason:      "An agent workflow interpolates untrusted event input into a command or prompt",
				File:        file,
				Line:        i + 1,
				Remediation: "Pass untrusted issue/PR/comment fields via sanitized environment variables (`env:`) instead of direct `${{ ... }}` interpolation in `run:` or `prompt:`.",
			})
			break
		}
	}
	return out
}
