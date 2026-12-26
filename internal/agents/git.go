package agents

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitPreCommitScript runs `fencectl diff-gate --staged` (and verifies `.fencectl.config.lock` when present) before every commit.
const legacyGitScript = `#!/bin/sh
# fencectl-managed-pre-commit
# Installed by fencectl — blocks secrets, test tampering, security regressions, and unapproved AI config/skill drift.
if [ -f ".fencectl.config.lock" ]; then
  fencectl lock --verify || exit $?
fi
fencectl diff-gate --staged || exit $?
`

// GitPreCommitChainedScript runs fencectl gates first, then chains the user's preserved pre-existing pre-commit hook.
const legacyChainedScript = `#!/bin/sh
# fencectl-managed-pre-commit (chains pre-existing hook at pre-commit.fencectl-backup)
# Installed by fencectl — blocks secrets, test tampering, security regressions, and unapproved AI config/skill drift.
if [ -f ".fencectl.config.lock" ]; then
  fencectl lock --verify || exit $?
fi
fencectl diff-gate --staged || exit $?
BACKUP_HOOK="$(dirname "$0")/pre-commit.fencectl-backup"
if [ -x "$BACKUP_HOOK" ]; then
  exec "$BACKUP_HOOK" "$@"
fi
`

const GitPreCommitScript = `#!/bin/sh
# fencectl-managed-pre-commit
# Check the index even when a staged change differs from the copy on disk.
if [ -e .fencectl.config.lock ] || git cat-file -e :.fencectl.config.lock 2>/dev/null || git cat-file -e HEAD:.fencectl.config.lock 2>/dev/null; then
  fencectl lock --verify --staged || exit $?
fi
fencectl diff-gate --staged || exit $?
`

const GitPreCommitChainedScript = GitPreCommitScript + `BACKUP_HOOK="$(dirname "$0")/pre-commit.fencectl-backup"
if [ ! -f "$BACKUP_HOOK" ]; then
  echo 'fencectl: missing preserved user pre-commit hook' >&2
  exit 2
fi
if [ -x "$BACKUP_HOOK" ]; then
  exec "$BACKUP_HOOK" "$@"
fi
`

// Only use Git's effective hook directory. Custom and shared hooks may affect
// unrelated repositories, so leave them to the user's hook manager.
func hooksDirectory(root string) (string, error) {
	probe := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	gitdir := filepath.Join(root, ".git")
	info, err := os.Lstat(gitdir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("linked or shared Git directory, integrate fencectl diff-gate --staged in your existing hook manager")
	}
	if _, err := probe("config", "--get", "core.hooksPath"); err == nil {
		return "", fmt.Errorf("custom core.hooksPath is active, leave it intact and add fencectl diff-gate --staged manually")
	} else if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 {
		return "", fmt.Errorf("inspect Git configuration: %w", err)
	}
	dir, err := probe("rev-parse", "--path-format=absolute", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("resolve repository hooks: %w", err)
	}
	want := filepath.Join(gitdir, "hooks")
	if !strings.EqualFold(filepath.Clean(dir), want) {
		return "", fmt.Errorf("Git hooks directory differs from the project, refusing to modify it")
	}
	return want, nil
}

func (set *changeSet) gitHook(root string, remove bool) error {
	dir, err := hooksDirectory(root)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "pre-commit")
	prev, err := readSnapshot(path)
	if err != nil {
		return err
	}
	backup := path + gitHookBackupSuffix
	saved, err := readSnapshot(backup)
	if err != nil {
		return err
	}
	body := string(prev.data)
	chained := body == GitPreCommitChainedScript || body == legacyChainedScript
	managed := chained || body == GitPreCommitScript || body == legacyGitScript
	if !managed && strings.Contains(body, gitHookManagedMarker) {
		return fmt.Errorf("locally modified pre-commit wrapper, review before changing it")
	}
	if saved.exists != chained {
		return fmt.Errorf("inconsistent pre-commit backup, inspect %s before retrying", backup)
	}
	if remove {
		if !managed {
			return nil
		}
		set.add(path, prev, saved)
		if chained {
			set.add(backup, saved, snapshot{})
		}
		return nil
	}
	if prev.exists && !managed {
		set.add(backup, saved, prev)
		chained = true
	}
	script := GitPreCommitScript
	if chained {
		script = GitPreCommitChainedScript
	}
	if managed && body == script && prev.mode&0111 != 0 {
		return nil
	}
	set.add(path, prev, snapshot{true, 0755, []byte(script)})
	return nil
}
