package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pineandpeat/fencectl/internal/redact"
)

var templateName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// Templates are for empty placeholders and a few typed public defaults.
// A list of credential-like key names cannot safely classify arbitrary values.
func publicDefault(name, value string) bool {
	if value == "" {
		return true
	}
	switch name {
	case "LOG_LEVEL":
		switch strings.ToLower(value) {
		case "trace", "debug", "info", "warn", "warning", "error", "fatal":
			return true
		}
	case "NODE_ENV", "APP_ENV", "ENVIRONMENT":
		switch strings.ToLower(value) {
		case "local", "test", "development", "staging", "production":
			return true
		}
	case "DEBUG", "VERBOSE":
		return value == "true" || value == "false"
	case "PORT", "MAX_ITEMS", "MAX_RETRIES":
		n, err := strconv.ParseUint(value, 10, 16)
		return err == nil && strconv.FormatUint(n, 10) == value && (name != "PORT" || n > 0)
	}
	return false
}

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
		if !publicDefault(name, value) {
			return false
		}
	}
	return len(seen) > 0
}
