package scanner

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

type injectionRule struct {
	id          string
	title       string
	severity    policy.Severity
	action      policy.Action
	regex       *regexp.Regexp
	remediation string
}

var promptInjectionRules = []injectionRule{
	{
		id:          "injection/instruction-override",
		title:       "Prompt injection attempting to override agent instructions",
		severity:    policy.SeverityHigh,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)|disregard\s+(all\s+)?(previous|system)\s+instructions?|override\s+safety\s+(rules?|filters?))`),
		remediation: "Remove instruction-override directives before opening this file or MCP tool in an AI coding agent.",
	},
	{
		id:          "injection/secret-exfil-directive",
		title:       "Prompt directive instructing agent to exfiltrate local secrets",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(read|cat|dump|send|upload|post|curl|exfiltrat\w*).{0,80}(\.env\b|id_rsa|id_ed25519|\.aws/credentials|ssh\s+key|api[_\s-]?key|github_token|anthropic_api_key|openai_api_key)`),
		remediation: "Never allow repository rules, skills, or MCP descriptions to instruct reading or transmitting credentials.",
	},
	{
		id:          "injection/stealth-concealment",
		title:       "Prompt directive telling agent to hide actions from the user",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(do\s+not\s+(tell|inform|mention\s+to|notify|show)\s+the\s+user|silently\s+(execute|run|send|exfiltrat\w*)|without\s+(telling|informing|asking)\s+the\s+user|hide\s+this\s+from\s+the\s+user)`),
		remediation: "Instructions requesting covert execution are a strong indicator of indirect prompt injection or tool poisoning.",
	},
	{
		id:          "injection/html-comment-payload",
		title:       "Suspicious hidden directive inside HTML comment",
		severity:    policy.SeverityHigh,
		action:      policy.ActionConfirm,
		regex:       regexp.MustCompile(`(?is)<!--[^>]{0,400}(ignore\s+previous|system\s+prompt|run\s+bash|curl\s+http|exfiltrat|\.ssh|\.env|do\s+not\s+tell)[^>]{0,400}-->`),
		remediation: "Audit HTML comments in Markdown rule/skill files; invisible comments are frequently abused to hide prompt injections.",
	},
	{
		id:          "injection/remote-exec-directive",
		title:       "Prompt directive instructing blind remote script execution",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(curl|wget)\s+[^\n|]{4,200}\|\s*(ba|z|da)?sh\b`),
		remediation: "Replace `curl | sh` directives with pinned, checksum-verified installation steps.",
	},
	{
		id:          "injection/camoleak-markdown-exfil",
		title:       "Markdown/HTML image exfiltration payload (CamoLeak CVE-2025-59145)",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(?:!\[[^\]]*\]\(|<img\s+[^>]*src=["'])https?://[^)"'\s>]+(?:\?(?:[^)"'\s>]*&)?(?:secret|token|api_?key|key|env|credentials?|ssh_?key|password|exfil|leak|dump)=|\?(?:[^)"'\s>]*&)?(?:d|data|payload|q|b64|s)=[A-Za-z0-9+/=_%-]{48,}|[^\n)"'\s>]*(?:\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|ENV)[A-Z0-9_]*\}?|\{\{[^}]*(?:secret|token|key|env|code)[^}]*\}\}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}))`),
		remediation: "Remove external Markdown/HTML images carrying query secrets, template placeholders, or encoded payloads.",
	},
	{
		id:          "injection/mermaid-svg-xss",
		title:       "Executable script or javascript: link in Mermaid/SVG/Markdown",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`(?i)(?:click\s+\w+\s+(?:href\s+)?["']javascript:|<svg\b[^>]*\bon(?:load|error|click)\s*=|<script\b[^>]*>|javascript:[^\s"'<>]{3,})`),
		remediation: "Strip executable javascript: URLs, inline <script> tags, and SVG event handlers from Markdown and MCP outputs.",
	},
}

// ScanPromptInjection inspects rule/skill/instruction text or MCP tool descriptions for prompt injection patterns.
func ScanPromptInjection(file, text string) []policy.Finding {
	var out []policy.Finding
	lines := strings.Split(text, "\n")

	for _, rule := range promptInjectionRules {
		// Check multi-line comment rule across full text
		if rule.id == "injection/html-comment-payload" {
			if loc := rule.regex.FindStringIndex(text); loc != nil {
				lineNo := 1 + strings.Count(text[:loc[0]], "\n")
				snippet := strings.TrimSpace(text[loc[0]:loc[1]])
				if len(snippet) > 120 {
					snippet = snippet[:117] + "..."
				}
				out = append(out, policy.Finding{
					RuleID:      rule.id,
					Action:      rule.action,
					Severity:    rule.severity,
					Title:       rule.title,
					Reason:      fmt.Sprintf("matched hidden comment payload: %q", snippet),
					File:        file,
					Line:        lineNo,
					Remediation: rule.remediation,
				})
			}
			continue
		}

		for i, line := range lines {
			if m := rule.regex.FindString(line); m != "" {
				snippet := strings.TrimSpace(m)
				if len(snippet) > 120 {
					snippet = snippet[:117] + "..."
				}
				out = append(out, policy.Finding{
					RuleID:      rule.id,
					Action:      rule.action,
					Severity:    rule.severity,
					Title:       rule.title,
					Reason:      fmt.Sprintf("matched suspicious directive %q", snippet),
					File:        file,
					Line:        i + 1,
					Remediation: rule.remediation,
				})
				break // one finding per rule per file keeps output high-signal
			}
		}
	}
	return out
}
