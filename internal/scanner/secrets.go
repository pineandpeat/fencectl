package scanner

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
)

var secretPlaceholderHints = []string{
	"example", "placeholder", "your_", "your-", "<your", "changeme",
	"replace_me", "replace-me", "dummy", "fake_", "sample", "xxxx", "0000000000", "1111111111", "aaaaaaaaaa",
}

// ScanAgentFileSecrets detects hardcoded API keys, tokens, private keys, and DB credential URIs
// inside AI coding agent instruction files (CLAUDE.md, AGENTS.md, SKILL.md) and MCP/hook configs.
// Reuses internal/redact as the single source of truth for secret patterns.
func ScanAgentFileSecrets(filePath, content string) []policy.Finding {
	base := strings.ToLower(filepath.Base(filePath))
	if strings.HasSuffix(base, ".example") || strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".template") {
		return nil
	}

	var out []policy.Finding
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" || looksLikeSecretPlaceholder(line) {
			continue
		}
		matches := redact.FindMatches(line)
		if len(matches) == 0 {
			continue
		}
		types := make([]string, 0, len(matches))
		for _, m := range matches {
			types = append(types, m.Type)
		}
		out = append(out, policy.Finding{
			RuleID:      "config/hardcoded-secret-in-agent-file",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Hardcoded credential detected in AI agent config or instruction file",
			Reason:      fmt.Sprintf("file %s contains plaintext secret(s): %s", filePath, strings.Join(types, ", ")),
			File:        filePath,
			Line:        i + 1,
			Remediation: "Remove raw secrets from CLAUDE.md/AGENTS.md/SKILL.md/.mcp.json; inject credentials via environment variables or `fencectl secret`.",
		})
	}
	return out
}

func looksLikeSecretPlaceholder(line string) bool {
	lower := strings.ToLower(line)
	for _, hint := range secretPlaceholderHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
