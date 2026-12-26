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
	{
		name:  "bearer-token",
		regex: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}`),
	},
	{
		name: "secret-param",
		// Match a literal as a whole, including escaped JSON quotation marks.
		// Stop unquoted URL values at the next query field.
		regex: regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9]*[_-])*(?:api[_-]?key|(?:access|auth|refresh)?[_-]?token|client[_-]?secret|secret[_-]?key|secret|password|passwd|pwd)\b["']?[ \t]*[:=][ \t]*(?:"(?:\\.|[^"\\\r\n])*"|'[^'\r\n]*'|[^\s"'&,;<>}]+)`),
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
			if p.name != "secret-param" && strings.Contains(orig, "[REDACTED:") && p.name != "private-key" {
				return orig
			}
			switch p.name {
			case "db-credential-uri":
				if idx := strings.Index(orig, "://"); idx > 0 {
					count++
					return orig[:idx+3] + "[REDACTED:db-credentials]@"
				}
			case "bearer-jwt":
				count++
				return "Bearer [REDACTED:jwt]"
			case "bearer-token":
				tok := strings.TrimSpace(orig[len("Bearer"):])
				if !looksLikeRealBearerToken(tok) {
					return orig
				}
				count++
				return "Bearer [REDACTED:bearer-token]"
			case "secret-param":
				prefix, value, quote := splitField(orig)
				if !literalValue(value) {
					return orig
				}
				count++
				return prefix + quote + "[REDACTED:secret-param]" + quote
			}
			count++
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
	return len(FindMatches(input)) > 0
}

// FindMatches returns all detected credential pattern categories and occurrence counts
// without constructing redacted output strings.
func FindMatches(input string) []Match {
	return findMatches(input, false)
}

// FindConfigMatches suppresses example values in instructional files only.
// A comment, URL or second example on the same line must not hide a match.
func FindConfigMatches(input string) []Match {
	return findMatches(input, true)
}

func findMatches(input string, config bool) []Match {
	if input == "" {
		return nil
	}
	var matches []Match
	for _, p := range patterns {
		idxs := p.regex.FindAllStringIndex(input, -1)
		count := 0
		for _, loc := range idxs {
			seg := input[loc[0]:loc[1]]
			if p.name != "secret-param" && p.name != "private-key" && strings.Contains(seg, "[REDACTED:") {
				continue
			}
			if p.name == "bearer-token" {
				tok := strings.TrimSpace(seg[len("Bearer"):])
				if !looksLikeRealBearerToken(tok) {
					continue
				}
			}
			if p.name == "secret-param" {
				_, value, _ := splitField(seg)
				if !literalValue(value) {
					continue
				}
				seg = value
			}
			if config && configExample(seg) {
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

var (
	reference = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)
	marker    = regexp.MustCompile(`^\[REDACTED:[a-z0-9-]+\]$`)
)

// The secret-param pattern guarantees a separator and matching quotes.
func splitField(field string) (prefix, value, quote string) {
	i := strings.IndexAny(field, "=:") + 1
	value = strings.TrimLeft(field[i:], " \t")
	prefix = field[:len(field)-len(value)]
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
		return prefix, value[1 : len(value)-1], value[:1]
	}
	return prefix, value, ""
}

func literalValue(value string) bool {
	return value != "" && !reference.MatchString(value) && !marker.MatchString(value)
}

// Example markers are intended for the beginning of a value in instructional
// files. They never suppress masking of user-facing output or replay data.
func configExample(seg string) bool {
	lower := strings.ToLower(seg)
	for _, prefix := range []string{"bearer ", "sk-proj-", "sk-ant-", "sk-", "ghp_", "github_pat_"} {
		if strings.HasPrefix(lower, prefix) {
			lower = strings.TrimPrefix(lower, prefix)
			break
		}
	}
	for _, hint := range []string{"<your", "replace_me", "replace-me", "fake_", "aaaaaaaaaa", "example", "placeholder", "your_", "your-", "changeme", "dummy", "sample", "xxxx", "0000000000", "1111111111"} {
		if strings.HasPrefix(lower, hint) {
			return true
		}
	}
	return false
}

// looksLikeRealBearerToken distinguishes high-entropy opaque bearer tokens from benign
// lowercase-hyphen prose labels (e.g. "Bearer public-non-jwt-token-label").
func looksLikeRealBearerToken(tok string) bool {
	if len(tok) < 20 || strings.Contains(tok, "[REDACTED:") {
		return false
	}
	hasDigit := false
	hasUpper := false
	hasLower := false
	hasTokenPunct := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c == '_' || c == '+' || c == '/' || c == '=' || c == '.':
			hasTokenPunct = true
		}
	}
	return hasDigit || (hasUpper && hasLower) || hasTokenPunct
}
