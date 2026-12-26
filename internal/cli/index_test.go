package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/configlock"
)

func gitFixture(t *testing.T) func(...string) string {
	t.Helper()
	fixture(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Setenv("GIT_CONFIG_COUNT", "0")
	git := func(args ...string) string {
		t.Helper()
		raw, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v %s", args, err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	git("init", "-q")
	git("config", "user.name", "Local fixture")
	git("config", "user.email", "test@example.invalid")
	git("config", "core.autocrlf", "false")
	git("config", "core.hooksPath", t.TempDir())
	return git
}

func TestGitIndexAndWorkingTreeDisagree(t *testing.T) {
	git := gitFixture(t)
	const lock = configlock.DefaultLockFile
	writeFixture(t, "AGENTS.md", "First revision\n")
	writeFixture(t, ".cursor/rules/example.mdc", "Format edits.\n")
	writeFixture(t, "vendor/AGENTS.md", "Unrelated dependency\n")
	writeFixture(t, "notes.txt", "initial\n")
	git("add", "-f", ".")
	callCLI(t, 2, "", "lock", "--verify", "--staged")
	out, _ := callCLI(t, 0, "", "lock", "--json")
	var lf configlock.Lockfile
	if err := json.Unmarshal([]byte(out), &lf); err != nil || len(lf.Entries) != 2 {
		t.Fatalf("unexpected pins %v %+v", err, lf)
	}
	git("add", lock)
	git("commit", "-qm", "initial")
	base := git("rev-parse", "HEAD")
	callCLI(t, 0, "", "lock", "--verify", "--staged")
	callCLI(t, 2, "", "lock", "--verify", "--staged", "--lock", "other")
	callCLI(t, 2, "", "lock", "--verify", "--staged", ".cursor")
	writeFixture(t, "AGENTS.md", "Edited in working tree\n")
	callCLI(t, 0, "", "lock", "--verify", "--staged")
	callCLI(t, 10, "", "lock", "--verify")
	git("add", "AGENTS.md")
	writeFixture(t, "AGENTS.md", "First revision\n")
	callCLI(t, 0, "", "lock", "--verify")
	out, _ = callCLI(t, 10, "", "lock", "--verify", "--staged", "--json")
	var drift configlock.VerifyReport
	if err := json.Unmarshal([]byte(out), &drift); err != nil || len(drift.Drifts) != 1 || drift.Drifts[0].Status != "modified" || drift.Drifts[0].Path != "AGENTS.md" {
		t.Fatalf("%s %v", out, err)
	}
	git("add", "AGENTS.md")
	git("rm", "--cached", "-q", "AGENTS.md")
	callCLI(t, 11, "", "lock", "--verify", "--staged")
	git("add", "AGENTS.md")
	writeFixture(t, ".pi/extensions/trial.ts", "export {}\n")
	git("add", ".pi")
	callCLI(t, 10, "", "lock", "--verify", "--staged")
	callCLI(t, 0, "", "lock")
	git("add", lock)
	callCLI(t, 0, "", "lock", "--verify", "--staged")
	git("commit", "-qm", "reviewed")
	callCLI(t, 0, "", "diff-gate", "--base", base)
	writeFixture(t, "notes.txt", "new\n// @ts-"+"ignore\n")
	out, _ = callCLI(t, 11, "", "diff-gate")
	if !strings.Contains(out, "diff/typecheck-suppression") || !strings.Contains(out, "notes.txt:2") {
		t.Fatal(out)
	}
	callCLI(t, 0, "", "diff-gate", "--staged")
	git("add", "notes.txt")
	callCLI(t, 0, "", "diff-gate")
	callCLI(t, 11, "", "diff-gate", "--staged")
	git("commit", "-qm", "review")
	callCLI(t, 11, "", "diff-gate", "--base", base)
	callCLI(t, 2, "", "diff-gate", "--base", "missing")
	for _, bad := range []string{"{", `{"version":2}`, `{"version":1,"entries":[{"path":""}]}`, `{"version":1,"entries":[{"path":"A"},{"path":"A"}]}`} {
		writeFixture(t, lock, bad)
		git("add", lock)
		callCLI(t, 2, "", "lock", "--verify", "--staged")
		callCLI(t, 2, "", "lock", "--verify")
	}
	// The index mode represents a symlink on all platforms, including Windows
	// hosts where creating a working-tree symlink requires elevated privileges.
	git("restore", "--source=HEAD", "--staged", "--worktree", lock)
	blob := git("rev-parse", "HEAD:AGENTS.md")
	git("update-index", "--add", "--cacheinfo", "120000,"+blob+",AGENTS.md")
	_, diag := callCLI(t, 2, "", "lock", "--verify", "--staged")
	if !strings.Contains(diag, "non-regular") {
		t.Fatal(diag)
	}
}

func TestVerifyingOlderLockNeverRewritesOrDeletesFiles(t *testing.T) {
	git := gitFixture(t)
	const path = "previously-covered.txt"
	writeFixture(t, path, "keep me")
	lock := configlock.Lockfile{Version: 1, Entries: []configlock.Entry{{Path: path, SHA256: strings.Repeat("b", 64), Size: 7}}}
	if err := configlock.Write(configlock.DefaultLockFile, &lock); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(configlock.DefaultLockFile)
	if err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	for _, args := range [][]string{{"lock", "--verify", "--json"}, {"lock", "--verify", "--json", "--staged"}} {
		out, _ := callCLI(t, 11, "", args...)
		if !strings.Contains(out, `"status": "untracked"`) || strings.Contains(out, "deleted") {
			t.Fatalf("wrong diagnosis for a retired path %s", out)
		}
	}
	if raw, err := os.ReadFile(configlock.DefaultLockFile); err != nil || string(raw) != string(orig) {
		t.Fatal("lock changed without review")
	}
	if raw, err := os.ReadFile(filepath.Clean(path)); err != nil || string(raw) != "keep me" {
		t.Fatal("fixture changed")
	}
}
