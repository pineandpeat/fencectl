package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/redact"
)

var (
	templateName    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	templateLiteral = regexp.MustCompile(`^(?:[A-Za-z]{1,16}|[0-9]{1,5})$`)
	privateName     = regexp.MustCompile(`KEY|TOKEN|PASS|CRED|SECRET|AUTH|PRIVATE|COOKIE|SIGNATURE|SESSION|CERT|BEARER|ACCESS|ACCOUNT|USER|DSN|URL|HOST|PROXY|ENDPOINT|COMMAND|SCRIPT|PATH`)
)

// EvaluateNativeWrite receives a complete write from a known client adapter.
// Generic tool metadata, edits and partial diffs never enter this path.
func (e *Engine) EvaluateNativeWrite(tool string, args map[string]any) Decision {
	path, _ := args["file_path"].(string)
	if tool == "write" {
		path, _ = args["path"].(string)
	}
	text, ok := args["content"].(string)
	candidate := ok && len(args) == 2 && (tool == "Write" || tool == "write") &&
		e.cfg.Profile == "balanced" && !e.cfg.StrictConfirm && newTemplate(path, text)
	return e.evaluateToolCall(tool, args, candidate)
}

// This check runs before the host opens the file. It is not an atomic
// create operation. Only allow a single absent file at the active root.
func newTemplate(path, text string) bool {
	if filepath.Base(path) != ".env.example" || len(text) == 0 || len(text) > 4096 {
		return false
	}
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}
	target := filepath.Join(cwd, ".env.example")
	if path != ".env.example" && filepath.FromSlash(path) != target {
		return false
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		return false
	}
	if redact.HasSecrets(text) {
		return false
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || !templateName.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
		if value != "" && (privateName.MatchString(name) || !templateLiteral.MatchString(value)) {
			return false
		}
	}
	return len(seen) > 0
}
