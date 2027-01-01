package diffgate

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/scanner"
)

type diffRule struct {
	id          string
	title       string
	severity    policy.Severity
	action      policy.Action
	regex       *regexp.Regexp
	testOnly    bool
	remediation string
}

var addedLineRules = []diffRule{
	// 1. Secret / API key leaks
	{
		id:          "diff/secret-anthropic-key",
		title:       "Hardcoded Anthropic API key in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		remediation: "Remove the Anthropic key from code and rotate it immediately.",
	},
	{
		id:          "diff/secret-openai-key",
		title:       "Hardcoded OpenAI API key in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b`),
		remediation: "Remove the API key from code, rotate it immediately, and load it from environment variables.",
	},
	{
		id:          "diff/secret-github-token",
		title:       "Hardcoded GitHub token in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}`),
		remediation: "Revoke and rotate the exposed GitHub token; use GitHub Secrets or local env vars.",
	},
	{
		id:          "diff/secret-aws-key",
		title:       "Hardcoded AWS Access Key ID in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		remediation: "Remove AWS credentials from source code and rotate IAM keys.",
	},
	{
		id:          "diff/secret-private-key",
		title:       "Private cryptographic key material in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`),
		remediation: "Never commit private keys to Git repositories.",
	},

	// 2. Agent test-tampering ("helpful lie" shortcuts)
	{
		id:          "diff/test-skip-added",
		title:       "Skipped or disabled test introduced in diff",
		severity:    policy.SeverityHigh,
		action:      policy.ActionConfirm,
		testOnly:    true,
		regex:       regexp.MustCompile(`\b(?:it|test|describe)\.skip\s*\(|\bx(?:it|test|describe)\s*\(|\bt\.Skip(?:f|Now)?\s*\(|@pytest\.mark\.skip\b|#\[\s*ignore\b|@Disabled\b`),
		remediation: "Fix the failing behavior instead of skipping tests to make CI pass.",
	},
	{
		id:          "diff/typecheck-suppression",
		title:       "Type/lint suppression directive added in diff",
		severity:    policy.SeverityMedium,
		action:      policy.ActionConfirm,
		regex:       regexp.MustCompile(`@ts-nocheck|@ts-ignore|nolint:all|#\s*type:\s*ignore\b`),
		remediation: "Fix the root type or lint error instead of silencing compiler checks.",
	},

	// 3. Security regressions introduced by agents trying to bypass errors
	{
		id:          "diff/tls-verify-disabled",
		title:       "TLS certificate verification disabled in diff",
		severity:    policy.SeverityCritical,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False`),
		remediation: "Fix certificate trust configuration instead of disabling TLS verification.",
	},
	{
		id:          "diff/world-writable-perms",
		title:       "World-writable file permissions (0777) added in diff",
		severity:    policy.SeverityHigh,
		action:      policy.ActionDeny,
		regex:       regexp.MustCompile(`\b(?:0o?777|chmod\s+(?:-R\s+)?777)\b`),
		remediation: "Use least-privilege file modes (0600 / 0644 / 0755).",
	},
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// Report summarizes diff-gate inspection results.
type Report struct {
	FilesChanged int              `json:"files_changed"`
	LinesAdded   int              `json:"lines_added"`
	Findings     []policy.Finding `json:"findings,omitempty"`
}

// InspectUnifiedDiff analyzes a standard `git diff` string for secret leaks, test tampering,
// invisible Unicode smuggling, and security regressions on newly added lines.
func InspectUnifiedDiff(diffText string) *Report {
	rep := &Report{}
	if strings.TrimSpace(diffText) == "" {
		return rep
	}

	filesSeen := make(map[string]bool)
	currentFile := ""
	currentLine, remaining := 0, 0

	for _, raw := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(raw, "diff --git ") {
			currentFile, currentLine, remaining = "", 0, 0
			continue
		}
		// "+++ " also occurs in added source lines. Only interpret it as a
		// path outside the new side of a hunk. Git quotes unusual bytes and
		// can append a tab after paths containing spaces.
		if remaining == 0 && strings.HasPrefix(raw, "+++ ") {
			path, _, _ := strings.Cut(strings.TrimPrefix(raw, "+++ "), "\t")
			if strings.HasPrefix(path, "\"") {
				if decoded, err := strconv.Unquote(path); err == nil {
					path = decoded
				}
			}
			currentFile, currentLine = "", 0
			if path != "/dev/null" && path != "" {
				currentFile = strings.TrimPrefix(path, "b/")
				filesSeen[currentFile] = true
			}
			continue
		}
		if m := hunkHeaderRe.FindStringSubmatch(raw); m != nil {
			n, _ := strconv.Atoi(m[1])
			currentLine, remaining = n-1, 1
			if m[2] != "" {
				remaining, _ = strconv.Atoi(m[2])
			}
			continue
		}
		if !strings.HasPrefix(raw, "+") && !strings.HasPrefix(raw, " ") {
			continue
		}
		currentLine++
		if remaining > 0 {
			remaining--
		}
		if strings.HasPrefix(raw, "+") {
			rep.InspectAddition(currentFile, currentLine, raw[1:])
		}
	}

	rep.FilesChanged = len(filesSeen)
	return rep
}

// InspectAddition runs the same rules on an already delimited line, without
// serializing untrusted text as a patch or parsing it as a hunk header.
func (rep *Report) InspectAddition(currentFile string, currentLine int, added string) {
	rep.LinesAdded++
	// Check invisible Unicode in added code/markdown lines
	for _, uf := range scanner.ScanInvisibleUnicode(currentFile, added) {
		uf.Line = currentLine
		rep.Findings = append(rep.Findings, uf)
	}

	isTest := isTestFile(currentFile)
	for _, rule := range addedLineRules {
		if rule.testOnly && !isTest {
			continue
		}
		if rule.regex.MatchString(added) {
			rep.Findings = append(rep.Findings, policy.Finding{
				RuleID:      rule.id,
				Action:      rule.action,
				Severity:    rule.severity,
				Title:       rule.title,
				Reason:      "Added line matches " + rule.id + " (source text omitted)",
				File:        currentFile,
				Line:        currentLine,
				Remediation: rule.remediation,
			})
		}
	}
}

// RunGitDiff executes `git diff` (staged or against a base ref) with color/ext-diff disabled
// and inspects the resulting patch.
func RunGitDiff(dir string, staged bool, baseRef string) (*Report, error) {
	args := []string{"diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--src-prefix=a/", "--dst-prefix=b/"}
	if staged {
		args = append(args, "--cached")
	} else if baseRef != "" {
		args = append(args, "--end-of-options", baseRef+"...HEAD")
	}
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return InspectUnifiedDiff(string(out)), nil
}

func isTestFile(p string) bool {
	lower := strings.ToLower(p)
	return strings.Contains(lower, "_test.") ||
		strings.Contains(lower, ".test.") ||
		strings.Contains(lower, ".spec.") ||
		strings.HasPrefix(lower, "test/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/")
}
