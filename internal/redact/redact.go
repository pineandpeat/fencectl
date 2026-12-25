package redact

import (
	"regexp"
	"strings"
)

type secretPattern struct {
	name  string
	regex *regexp.Regexp
}

var patterns = []secretPattern{
	{
		name:  "private-key",
		regex: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|.*)`),
	},
	{
		name:  "anthropic-key",
		regex: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name:  "openai-key",
		regex: regexp.MustCompile(`\bsk-(?:proj-|live-|test-|svcacct-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name:  "github-token",
		regex: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}`),
	},
	{
		name:  "aws-access-key",
		regex: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		name:  "slack-token",
		regex: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		name:  "stripe-key",
		regex: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`),
	},
	{
		name:  "google-api-key",
		regex: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		name:  "db-credential-uri",
		regex: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/"']+:[^@\s"']+@`),
	},
	{
		name:  "bearer-jwt",
		regex: regexp.MustCompile(`(?i)\bBearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
}

// Match records a single secret redaction category and count.
type Match struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// Result holds the redacted text and summary of stripped credentials.
type Result struct {
	Text    string  `json:"text"`
	Total   int     `json:"total"`
	Matches []Match `json:"matches,omitempty"`
}

// Text scans input and replaces any detected API keys, tokens, private keys,
// JWTs, or database credential URIs with `[REDACTED:<type>]`.
func Text(input string) Result {
	if input == "" {
		return Result{Text: ""}
	}
	out := input
	var matches []Match
	total := 0

	for _, p := range patterns {
		count := 0
		out = p.regex.ReplaceAllStringFunc(out, func(orig string) string {
			if strings.Contains(orig, "[REDACTED:") {
				return orig
			}
			count++
			if p.name == "db-credential-uri" {
				if idx := strings.Index(orig, "://"); idx > 0 {
					return orig[:idx+3] + "[REDACTED:db-credentials]@"
				}
			}
			if p.name == "bearer-jwt" {
				return "Bearer [REDACTED:jwt]"
			}
			return "[REDACTED:" + p.name + "]"
		})
		if count > 0 {
			total += count
			matches = append(matches, Match{Type: p.name, Count: count})
		}
	}

	return Result{
		Text:    out,
		Total:   total,
		Matches: matches,
	}
}

// HasSecrets returns true if input contains any recognizable credential pattern without allocating replacement strings.
func HasSecrets(input string) bool {
	if input == "" {
		return false
	}
	for _, p := range patterns {
		if p.regex.MatchString(input) {
			return true
		}
	}
	return false
}

// FindMatches returns all detected credential pattern categories and occurrence counts
// without constructing redacted output strings.
func FindMatches(input string) []Match {
	if input == "" {
		return nil
	}
	var matches []Match
	for _, p := range patterns {
		idxs := p.regex.FindAllStringIndex(input, -1)
		count := 0
		for _, loc := range idxs {
			if strings.Contains(input[loc[0]:loc[1]], "[REDACTED:") {
				continue
			}
			count++
		}
		if count > 0 {
			matches = append(matches, Match{Type: p.name, Count: count})
		}
	}
	return matches
}
