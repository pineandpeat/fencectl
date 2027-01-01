// Package review prepares one bounded text replacement for a local operator.
// It does not issue credentials, edit policy or invoke the proposed content.
package review

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pineandpeat/fencectl/internal/diffgate"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/scanner"
)

const (
	maxFile    = 256 << 10
	maxLines   = 160
	maxPreview = 16 << 10
)

// All errors are safe for diagnostics. Never embed paths, text or OS errors.
var (
	ErrPolicy     = errors.New("review requires review_edits in an enforcing policy with a write-capable base role and ordinary unprotected paths")
	ErrPath       = errors.New("use two distinct, existing regular text files under the project root, without hidden paths or links")
	ErrContent    = errors.New("review refused binary, unsafe or potentially sensitive text")
	ErrSize       = errors.New("review needs files up to 256 KiB and one changed span up to 160 lines and 16 KiB rendered")
	ErrUnchanged  = errors.New("nothing to apply, the two files are identical")
	ErrFindings   = errors.New("diff checks flagged the proposed replacement, review it manually")
	ErrStale      = errors.New("files, location or policy changed, start a new review")
	ErrDeclined   = errors.New("approval missing, cancelled or expired")
	ErrWrite      = errors.New("could not replace the reviewed file")
	ErrAudit      = errors.New("cannot verify or record the approval in the local audit log")
	ErrIncomplete = errors.New("the file was replaced but the audit result could not be saved")
)

type Summary struct {
	Removed int  `json:"removed"`
	Added   int  `json:"added"`
	Applied bool `json:"applied"`
}

func safeText(text string) bool {
	if !utf8.ValidString(text) || strings.ContainsAny(strings.ReplaceAll(text, "\r\n", "\n"), "\r") {
		return false
	}
	for _, r := range text {
		if r != '\r' && r != '\n' && r != '\t' && (!unicode.IsPrint(r) || unicode.Is(unicode.Cf, r)) {
			return false
		}
	}
	return len(scanner.ScanInvisibleUnicode("", text)) == 0 && redact.Text(text).Total == 0
}

func localName(name string) bool {
	if !filepath.IsLocal(name) || !safeText(name) || strings.ContainsAny(name, "\r\n\t:") {
		return false
	}
	slash := filepath.ToSlash(name)
	if strings.Contains(slash, "\\") {
		return false
	}
	for part := range strings.SplitSeq(slash, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}

func lines(text string) []string {
	parts := strings.SplitAfter(text, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// Use a single contiguous replacement so no intermediary changes can be
// elided. Keep line endings and quote each line, including a final partial one.
func render(target, draft snapshot) (string, Summary, error) {
	before, after := lines(target.text), lines(draft.text)
	start := 1
	for len(before) > 0 && len(after) > 0 && before[0] == after[0] {
		before, after = before[1:], after[1:]
		start++
	}
	for len(before) > 0 && len(after) > 0 && before[len(before)-1] == after[len(after)-1] {
		before, after = before[:len(before)-1], after[:len(after)-1]
	}
	summary := Summary{Removed: len(before), Added: len(after)}
	if summary.Removed+summary.Added == 0 {
		return "", Summary{}, ErrUnchanged
	}
	if summary.Removed+summary.Added > maxLines {
		return "", Summary{}, ErrSize
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Replace %q from %q\nChanged span starts at line %d (-%d +%d). Quoted text includes line endings.\n", target.name, draft.name, start, len(before), len(after))
	for i, line := range before {
		fmt.Fprintf(&out, "- %d %q\n", start+i, line)
	}
	var report diffgate.Report
	for i, line := range after {
		report.InspectAddition(filepath.ToSlash(target.name), start+i, strings.TrimSuffix(line, "\n"))
		if len(report.Findings) > 0 {
			return "", Summary{}, ErrFindings
		}
		fmt.Fprintf(&out, "+ %d %q\n", start+i, line)
	}
	if out.Len() > maxPreview {
		return "", Summary{}, ErrSize
	}
	return out.String(), summary, nil
}
