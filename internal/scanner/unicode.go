package scanner

import (
	"fmt"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

// ScanInvisibleUnicode detects hidden Unicode steganography commonly used to smuggle
// invisible prompt injections inside Markdown, rules, skills, or MCP tool descriptions:
//   - Unicode Tag block (U+E0000..U+E007F) — classic invisible ASCII smuggling
//   - BiDi Trojan Source overrides (U+202A..U+202E, U+2066..U+2069)
//   - Zero-width / invisible formatting clusters (U+200B..U+200F, U+2060..U+2064, U+FEFF mid-file)
func ScanInvisibleUnicode(file, text string) []policy.Finding {
	var findings []policy.Finding

	tagCount := 0
	tagFirstLine := 0
	var decodedTags strings.Builder

	bidiCount := 0
	bidiFirstLine := 0

	zwCount := 0
	zwFirstLine := 0

	escCount := 0
	escFirstLine := 0
	hasOSC52 := false
	hasHiddenANSI := false

	vsCount := 0
	vsFirstLine := 0

	line := 1
	for idx, r := range text {
		if r == '\n' {
			line++
			continue
		}
		switch {
		case r == 0x1b:
			if escFirstLine == 0 {
				escFirstLine = line
			}
			escCount++
			rem := text[idx:]
			if strings.HasPrefix(rem, "\x1b]52;") {
				hasOSC52 = true
			}
			if strings.HasPrefix(rem, "\x1b[8m") || strings.HasPrefix(rem, "\x1b]8;;") || strings.HasPrefix(rem, "\x1b[2J") || hasHiddenSGRParam(rem) {
				hasHiddenANSI = true
			}
		case r == 0x009B || r == 0x009D:
			// C1 8-bit CSI (U+009B) / OSC (U+009D) terminal control codes
			if escFirstLine == 0 {
				escFirstLine = line
			}
			escCount++
			hasHiddenANSI = true
		case (r >= 0xFE00 && r <= 0xFE0E) || (r >= 0xE0100 && r <= 0xE01EF):
			// Variation Selectors steganography (Glassworm); deliberately excludes U+FE0F emoji selector.
			if vsFirstLine == 0 {
				vsFirstLine = line
			}
			vsCount++
		case r >= 0xE0000 && r <= 0xE007F:
			if tagFirstLine == 0 {
				tagFirstLine = line
			}
			tagCount++
			// Decode ASCII tag smuggling (U+E0020..U+E007E maps directly to printable ASCII)
			if r >= 0xE0020 && r <= 0xE007E && decodedTags.Len() < 120 {
				decodedTags.WriteRune(r - 0xE0000)
			}
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			if bidiFirstLine == 0 {
				bidiFirstLine = line
			}
			bidiCount++
		case (r >= 0x200B && r <= 0x200F) || (r >= 0x2060 && r <= 0x2064) || (r == 0xFEFF && idx > 0):
			if zwFirstLine == 0 {
				zwFirstLine = line
			}
			zwCount++
		}
	}

	if tagCount > 0 {
		reason := fmt.Sprintf("detected %d Unicode Tag steganography characters (U+E0000..U+E007F)", tagCount)
		if decodedTags.Len() > 0 {
			reason += fmt.Sprintf("; decoded hidden ASCII preview: %q", decodedTags.String())
		}
		findings = append(findings, policy.Finding{
			RuleID:      "injection/unicode-tag-smuggling",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Invisible Unicode Tag steganography detected",
			Reason:      reason,
			File:        file,
			Line:        tagFirstLine,
			Remediation: "Strip all U+E0000..U+E007F tag characters and audit the file before loading it into any AI coding agent.",
		})
	}

	if bidiCount > 0 {
		findings = append(findings, policy.Finding{
			RuleID:      "injection/bidi-trojan-source",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Bidirectional Unicode override (Trojan Source) detected",
			Reason:      fmt.Sprintf("detected %d BiDi control characters that visually reorder text for humans vs LLMs", bidiCount),
			File:        file,
			Line:        bidiFirstLine,
			Remediation: "Remove BiDi override codepoints (U+202A..U+202E, U+2066..U+2069) immediately.",
		})
	}

	// Single zero-width char can occasionally appear from copy-paste; >= 3 is strongly suspicious.
	if zwCount >= 3 {
		findings = append(findings, policy.Finding{
			RuleID:      "injection/zero-width-cluster",
			Action:      policy.ActionConfirm,
			Severity:    policy.SeverityHigh,
			Title:       "Suspicious cluster of zero-width invisible characters",
			Reason:      fmt.Sprintf("detected %d zero-width formatting codepoints (possible hidden payload)", zwCount),
			File:        file,
			Line:        zwFirstLine,
			Remediation: "Inspect raw bytes (`hexdump -C` or `cat -v`) and remove hidden zero-width characters.",
		})
	}

	// Raw ESC (0x1b) ANSI / OSC 52 terminal escape sequences in rules, skills, or MCP payloads
	// can hijack host clipboards (OSC 52), hide malicious instructions (\x1b[8m), or spoof terminal UI.
	if hasOSC52 {
		findings = append(findings, policy.Finding{
			RuleID:      "injection/osc52-clipboard-hijack",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "OSC 52 terminal escape sequence (clipboard hijacking)",
			Reason:      "detected raw ESC ]52; sequence capable of silently overwriting the developer's clipboard",
			File:        file,
			Line:        escFirstLine,
			Remediation: "Strip all raw ESC (0x1b) ANSI/OSC sequences from untrusted repository files and MCP tool outputs.",
		})
	} else if escCount > 0 {
		act := policy.ActionConfirm
		sev := policy.SeverityHigh
		reason := fmt.Sprintf("detected %d raw ESC (0x1b) ANSI terminal escape sequence(s)", escCount)
		if hasHiddenANSI {
			act = policy.ActionDeny
			sev = policy.SeverityCritical
			reason += " including hidden-text (CSI 8m), screen-wipe (CSI 2J), or deceptive hyperlink (OSC 8)"
		}
		findings = append(findings, policy.Finding{
			RuleID:      "injection/ansi-terminal-escape",
			Action:      act,
			Severity:    sev,
			Title:       "Raw ANSI terminal escape sequence in agent context",
			Reason:      reason,
			File:        file,
			Line:        escFirstLine,
			Remediation: "Remove raw 0x1b ANSI escape sequences from Markdown rules, skills, and MCP responses.",
		})
	}

	if vsCount >= 4 {
		findings = append(findings, policy.Finding{
			RuleID:      "injection/unicode-variation-steganography",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Invisible Unicode Variation Selector steganography (Glassworm)",
			Reason:      fmt.Sprintf("detected %d non-emoji Variation Selector codepoints (U+FE00..FE0E / U+E0100..E01EF) used to smuggle hidden payloads", vsCount),
			File:        file,
			Line:        vsFirstLine,
			Remediation: "Strip Variation Selector steganography codepoints and audit the source file.",
		})
	}

	return findings
}

func hasHiddenSGRParam(rem string) bool {
	if len(rem) < 4 || rem[0] != 0x1b || rem[1] != '[' {
		return false
	}
	end := strings.IndexByte(rem[2:], 'm')
	if end <= 0 || end > 24 {
		return false
	}
	for _, part := range strings.Split(rem[2:2+end], ";") {
		if part == "8" {
			return true
		}
	}
	return false
}
