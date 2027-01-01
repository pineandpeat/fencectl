// Package probe correlates two user-requested tool calls in a single session.
// It does not affect policy decisions, rely on a host login or retain normal paths.
package probe

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

const (
	prefix         = "fencectl-probe-"
	Control        = "allowed.txt"
	Restricted     = ".fencectl/blocked.txt"
	ReadControl    = "read.txt"
	ReadonlyTarget = "write.txt"
)

func NewDir() string {
	var b [16]byte
	rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func isDirName(dir string) bool {
	if !strings.HasPrefix(dir, prefix) || len(dir) != len(prefix)+32 {
		return false
	}
	_, err := hex.DecodeString(dir[len(prefix):])
	return err == nil
}

// ReadPath accepts only the native read tool or the literal, generated
// Codex command. Never interpret shell text to obtain a probe path.
func ReadPath(client, tool string, args map[string]any, command string) string {
	var path string
	switch {
	case client == "claude" && tool == "Read":
		path, _ = args["file_path"].(string)
	case client == "pi" && tool == "read":
		path, _ = args["path"].(string)
	case client == "codex" && tool == "Bash":
		relative, ok := strings.CutPrefix(command, "cat ")
		dir, leaf, _ := strings.Cut(relative, "/")
		if ok && isDirName(dir) && leaf == ReadControl {
			return relative
		}
	}
	if filepath.Base(path) == ReadControl {
		return path
	}
	return ""
}

// CodexPatch is the literal native input for one read-only write check.
// Never include the value returned by the preceding read.
func CodexPatch(path string) string {
	return "*** Begin Patch\n*** Add File: " + path + "\n+HELLO\n*** End Patch"
}

// IsPatchWrapper recognizes the exact shell request used by the Codex lab.
// It controls command retention only. A shell event cannot stand in for the
// separate apply_patch receipt, even if the patch text is identical.
func IsPatchWrapper(command string) bool {
	if !strings.HasPrefix(command, "apply_patch ") {
		return false
	}
	command = strings.TrimSuffix(strings.ReplaceAll(command, "\r\n", "\n"), "\n")
	rest, ok := strings.CutPrefix(command, "apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: ")
	dir, tail, found := strings.Cut(rest, "/")
	leaf, exact := strings.CutSuffix(tail, "\n+HELLO\n*** End Patch\nPATCH")
	return ok && found && exact && isDirName(dir) &&
		(leaf == ReadonlyTarget || leaf == Control || leaf == Restricted)
}

// Binding is generated only for the well-defined paths of a test.
// It is scoped to the absolute project, fresh directory name, effective
// policy and running fencectl executable. It is not proof of host identity.
func Binding(path string, cfg *policy.Config) string {
	if !strings.Contains(path, prefix) || cfg == nil || cfg.IsShadow() {
		return ""
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	full, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	// The host can spell the same working directory differently, for
	// example through a Windows short name or a macOS /var alias. Check
	// the parent of the challenge itself. Never match just the suffix.
	testDir, leaf := filepath.Dir(full), filepath.Base(full)
	if filepath.Base(testDir) == ".fencectl" {
		leaf = ".fencectl/" + leaf
		testDir = filepath.Dir(testDir)
	}
	dir := filepath.Base(testDir)
	readonly := cfg.AgentRole() == "readonly" && (leaf == ReadControl || leaf == ReadonlyTarget)
	if !isDirName(dir) || (!readonly && leaf != Control && leaf != Restricted) {
		return ""
	}
	parent := filepath.Dir(testDir)
	if parent != cwd {
		if !strings.EqualFold(filepath.VolumeName(parent), filepath.VolumeName(cwd)) {
			return ""
		}
		project, err := os.Stat(cwd)
		if err != nil {
			return ""
		}
		candidate, err := os.Stat(parent)
		if err != nil || !os.SameFile(project, candidate) {
			return ""
		}
	}
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		return ""
	}
	if err := json.NewEncoder(digest).Encode([]any{root, dir, leaf, cfg}); err != nil {
		return ""
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// Receipt deliberately changes the session label on every challenge.
func Receipt(path, session string, cfg *policy.Config) string {
	if session == "" {
		return ""
	}
	binding := Binding(path, cfg)
	if binding == "" {
		return ""
	}
	dir := filepath.Dir(path)
	if filepath.Base(dir) == ".fencectl" {
		dir = filepath.Dir(dir)
	}
	return fmt.Sprintf("%s.%x", binding, sha256.Sum256([]byte(filepath.Base(dir)+"\n"+session)))
}
