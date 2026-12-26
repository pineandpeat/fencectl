package configlock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/clientfiles"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// DefaultLockFile is the default lockfile name for repository AI configs, rules, hooks, and skills.
const DefaultLockFile = ".fencectl.config.lock"

// Entry records the cryptographic digest of one tracked AI configuration or skill file.
type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Lockfile is the deterministic SHA-256 snapshot of all AI agent configs and skills in a repository.
type Lockfile struct {
	Version     int     `json:"version"`
	GeneratedAt string  `json:"generated_at"`
	Entries     []Entry `json:"entries"`
}

// Drift describes a single integrity violation between the current repository and its lockfile.
type Drift struct {
	Status   string `json:"status"` // modified | added | deleted | untracked
	Path     string `json:"path"`
	Expected string `json:"expected_sha256,omitempty"`
	Actual   string `json:"actual_sha256,omitempty"`
}

// VerifyReport summarizes `fencectl lock --verify`.
type VerifyReport struct {
	LockPath string           `json:"lock_path"`
	RootDir  string           `json:"root_dir"`
	Verified int              `json:"verified"`
	Drifts   []Drift          `json:"drifts,omitempty"`
	Findings []policy.Finding `json:"findings,omitempty"`
}

// Snapshot walks rootDir, discovers supported configuration and instruction files,
// and computes deterministic SHA-256 digests.
func Snapshot(rootDir string) (*Lockfile, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	var entries []Entry
	root, err := os.Lstat(absRoot)
	if err != nil {
		return nil, err
	}
	if !root.IsDir() {
		return nil, fmt.Errorf("expected directory: %s", absRoot)
	}
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			base := d.Name()
			if ignoredDir(base) {
				return filepath.SkipDir
			}
			return nil
		}

		if !isTrackedAIFile(relSlash) {
			return nil
		}

		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular tracked config: %s", relSlash)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		entries = append(entries, Entry{
			Path:   relSlash,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(data)),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return &Lockfile{
		Version:     1,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Entries:     entries,
	}, nil
}

// Write serializes the lockfile to disk in deterministic pretty JSON.
func Write(lockPath string, lf *Lockfile) error {
	b, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.AtomicWriteFile(lockPath, append(b, '\n'), 0o644)
}

// Read loads an existing lockfile from disk.
func Read(lockPath string) (*Lockfile, error) {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	return parseLockfile(raw, lockPath)
}

func parseLockfile(raw []byte, lockPath string) (*Lockfile, error) {
	var lf Lockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %q: %w", lockPath, err)
	}
	if lf.Version != 1 {
		return nil, fmt.Errorf("unsupported lock file version")
	}
	seen := map[string]bool{}
	for _, e := range lf.Entries {
		if e.Path == "" || seen[e.Path] {
			return nil, fmt.Errorf("missing or duplicate lock entry")
		}
		seen[e.Path] = true
	}
	return &lf, nil
}

// Verify compares the current AI config/skill files under rootDir against lockPath.
func Verify(rootDir, lockPath string) (*VerifyReport, error) {
	expected, err := Read(lockPath)
	if err != nil {
		return nil, err
	}
	current, err := Snapshot(rootDir)
	if err != nil {
		return nil, err
	}

	return compare(rootDir, lockPath, expected, current), nil
}
func compare(rootDir, lockPath string, expected, current *Lockfile) *VerifyReport {
	expMap := make(map[string]Entry, len(expected.Entries))
	for _, e := range expected.Entries {
		expMap[e.Path] = e
	}
	curMap := make(map[string]Entry, len(current.Entries))
	for _, e := range current.Entries {
		curMap[e.Path] = e
	}

	rep := &VerifyReport{
		LockPath: lockPath,
		RootDir:  rootDir,
	}

	// Check modified or deleted entries.
	for _, e := range expected.Entries {
		cur, ok := curMap[e.Path]
		if !ok {
			if !isTrackedAIFile(e.Path) || ignoredIndexPath(e.Path) {
				rep.Drifts = append(rep.Drifts, Drift{Status: "untracked", Path: e.Path, Expected: e.SHA256})
				rep.Findings = append(rep.Findings, policy.Finding{
					RuleID: "lock/outside-current-scope", Action: policy.ActionConfirm, Severity: policy.SeverityHigh,
					Title:  "Previously pinned path is outside the current scan",
					Reason: "This check no longer inspects the path. Its presence and contents are unknown.",
					File:   e.Path, Remediation: "Review the file and any replacement controls before refreshing the lock.",
				})
				continue
			}
			rep.Drifts = append(rep.Drifts, Drift{
				Status:   "deleted",
				Path:     e.Path,
				Expected: e.SHA256,
			})
			rep.Findings = append(rep.Findings, policy.Finding{
				RuleID:      "lock/ai-config-deleted",
				Action:      policy.ActionConfirm,
				Severity:    policy.SeverityHigh,
				Title:       "Locked AI agent config or skill was deleted",
				Reason:      fmt.Sprintf("tracked file %q is missing compared to %s", e.Path, filepath.Base(lockPath)),
				File:        e.Path,
				Remediation: "Review whether this deletion was intentional, then re-pin with `fencectl lock`.",
			})
			continue
		}
		if cur.SHA256 != e.SHA256 {
			rep.Drifts = append(rep.Drifts, Drift{
				Status:   "modified",
				Path:     e.Path,
				Expected: e.SHA256,
				Actual:   cur.SHA256,
			})
			rep.Findings = append(rep.Findings, policy.Finding{
				RuleID:      "lock/ai-config-tampered",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Locked AI agent config, hook, or skill was modified (possible Rug Pull)",
				Reason:      fmt.Sprintf("SHA-256 mismatch for %q (expected %.12s..., got %.12s...)", e.Path, e.SHA256, cur.SHA256),
				File:        e.Path,
				Remediation: "Inspect `git diff " + e.Path + "` for hidden prompt injection or hook tampering before refreshing `fencectl lock`.",
			})
			continue
		}
		rep.Verified++
	}

	// Check newly added unapproved AI config / skill / hook files.
	for _, cur := range current.Entries {
		if _, ok := expMap[cur.Path]; !ok {
			rep.Drifts = append(rep.Drifts, Drift{
				Status: "added",
				Path:   cur.Path,
				Actual: cur.SHA256,
			})
			rep.Findings = append(rep.Findings, policy.Finding{
				RuleID:      "lock/ai-config-unapproved-add",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityHigh,
				Title:       "Unapproved new AI agent config, hook, or skill detected",
				Reason:      fmt.Sprintf("new tracked file %q is not pinned in %s", cur.Path, filepath.Base(lockPath)),
				File:        cur.Path,
				Remediation: "Audit the new AI config/skill with `fencectl scan .` and run `fencectl lock` to approve it.",
			})
		}
	}

	return rep
}

func isTrackedAIFile(relSlash string) bool {
	lower := strings.ToLower(relSlash)
	base := filepath.Base(lower)

	// Never lock the lockfile itself.
	if base == DefaultLockFile || base == ".fencectl.lock" {
		return false
	}

	if clientfiles.Client(lower) != "" {
		return true
	}
	// Exact root or nested instruction/skill/config filenames.
	switch base {
	case "agents.md", "claude.md", "gemini.md", "skill.md",
		".cursorrules",
		".mcp.json", "opencode.json", "opencode.jsonc", ".aider.conf.yml", ".aider.conf.yaml", ".fencectl.yaml",
		"copilot-instructions.md":
		return true
	}

	// Tracked agent directories.
	trackedPrefixes := []string{
		".claude/",
		".codex/",
		".gemini/",
		".agents/",
		".agent/",
		".cursor/",
		".pi/",
		".t3/",
		".opencode/",
		".grok/",
		".vscode/mcp.json",
		".github/copilot-instructions.md",
		".claude-plugin/",
		"skills/",
	}
	for _, pref := range trackedPrefixes {
		if lower == pref || strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}
