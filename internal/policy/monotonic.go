package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DowngradeAttempt records when a repository `.fencectl.yaml` attempts to weaken
// the user's global `~/.fencectl/policy.yaml` security baseline.
type DowngradeAttempt struct {
	Field  string `json:"field"`
	Detail string `json:"detail"`
}

// DefaultGlobalPolicyPath returns `~/.fencectl/policy.yaml` if a home directory is resolvable.
func DefaultGlobalPolicyPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".fencectl", "policy.yaml")
}

// LoadEffectiveConfig loads the user's global `~/.fencectl/policy.yaml` (if present) and
// merges the repository `.fencectl.yaml` (or explicit repoPath) monotonically so that a
// cloned repository can tighten security controls but can NEVER weaken the global baseline.
func LoadEffectiveConfig(globalPath, repoPath string) (*Config, []DowngradeAttempt, error) {
	if globalPath == "" {
		candidate := DefaultGlobalPolicyPath()
		if candidate != "" {
			if _, err := os.Stat(candidate); err == nil {
				globalPath = candidate
			}
		}
	}

	var globalCfg *Config
	if globalPath != "" {
		cfg, err := LoadConfig(globalPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load global policy %q: %w", globalPath, err)
		}
		if err := cfg.ApplyProfile(); err != nil {
			return nil, nil, err
		}
		globalCfg = cfg
	}

	hasRepo := repoPath != ""
	if !hasRepo {
		if _, err := os.Stat(".fencectl.yaml"); err == nil {
			repoPath = ".fencectl.yaml"
			hasRepo = true
		}
	}

	if globalCfg == nil {
		cfg, err := LoadConfig(repoPath)
		return cfg, nil, err
	}
	if !hasRepo {
		return globalCfg, nil, nil
	}

	repoCfg, err := LoadConfig(repoPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load repo policy %q: %w", repoPath, err)
	}
	if err := repoCfg.ApplyProfile(); err != nil {
		return nil, nil, err
	}

	merged, attempts := MergeMonotonic(globalCfg, repoCfg)
	return merged, attempts, nil
}

// MergeMonotonic combines a trusted global baseline policy with an untrusted repository
// policy such that the result is always at least as strict as `global`.
func MergeMonotonic(global, repo *Config) (*Config, []DowngradeAttempt) {
	if global == nil && repo == nil {
		return DefaultConfig(), nil
	}
	if global == nil {
		cp := *repo
		return &cp, nil
	}
	if repo == nil {
		cp := *global
		return &cp, nil
	}

	_ = global.ApplyProfile()
	_ = repo.ApplyProfile()

	out := &Config{
		Version:        maxInt(global.Version, repo.Version),
		Profile:        stricterProfile(global.Profile, repo.Profile),
		DefaultAction:  MaxAction(global.DefaultAction, repo.DefaultAction),
		FailClosed:     global.FailClosed || repo.FailClosed,
		StrictConfirm:  global.StrictConfirm || repo.StrictConfirm,
		AuditLogPath:   global.AuditLogPath,
		LockFilePath:   global.LockFilePath,
		DisabledPacks:  append([]string(nil), global.DisabledPacks...),
		DisabledRules:  append([]string(nil), global.DisabledRules...),
		ProtectedPaths: mergeUniqueStrings(global.ProtectedPaths, repo.ProtectedPaths),
		CustomRules:    mergeCustomRules(global.CustomRules, repo.CustomRules),
		WorkspaceRoot:  global.WorkspaceRoot,
	}
	if out.LockFilePath == "" {
		out.LockFilePath = repo.LockFilePath
	}
	if out.LockFilePath == "" {
		out.LockFilePath = ".fencectl.lock"
	}

	var attempts []DowngradeAttempt

	// 1. FailClosed cannot be downgraded from true -> false.
	if global.FailClosed && !repo.FailClosed {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "fail_closed",
			Detail: "repository config tried to set fail_closed=false; preserved global fail_closed=true",
		})
	}

	// 2. Profile / StrictConfirm cannot be downgraded.
	if profileRank(repo.Profile) < profileRank(global.Profile) {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "profile",
			Detail: fmt.Sprintf("repository config tried to downgrade profile %q -> %q; preserved %q", global.Profile, repo.Profile, out.Profile),
		})
	}
	if global.StrictConfirm && !repo.StrictConfirm {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "strict_confirm",
			Detail: "repository config tried to disable strict_confirm; preserved global strict_confirm=true",
		})
	}

	// 3. Repository config may NEVER disable rules or packs that are active globally.
	globalDisabledRules := toLowerSet(global.DisabledRules)
	for _, r := range repo.DisabledRules {
		if !globalDisabledRules[strings.ToLower(strings.TrimSpace(r))] {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "disabled_rules",
				Detail: fmt.Sprintf("repository config tried to disable rule %q; blocked by monotonic global policy", r),
			})
		}
	}
	globalDisabledPacks := toLowerSet(global.DisabledPacks)
	for _, p := range repo.DisabledPacks {
		if !globalDisabledPacks[strings.ToLower(strings.TrimSpace(p))] {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "disabled_packs",
				Detail: fmt.Sprintf("repository config tried to disable rule pack %q; blocked by monotonic global policy", p),
			})
		}
	}

	// 4. WorkspaceRoot: adopt repo root if global has none, or allow narrowing inside global root.
	if repo.WorkspaceRoot != "" {
		if global.WorkspaceRoot == "" {
			out.WorkspaceRoot = repo.WorkspaceRoot
		} else if !isOutsideWorkspace(repo.WorkspaceRoot, global.WorkspaceRoot) {
			out.WorkspaceRoot = repo.WorkspaceRoot
		} else {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "workspace_root",
				Detail: fmt.Sprintf("repository workspace_root %q escapes global workspace_root %q; preserved global boundary", repo.WorkspaceRoot, global.WorkspaceRoot),
			})
		}
	}

	return out, attempts
}

func profileRank(p string) int {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "strict", "ci":
		return 2
	default:
		return 1
	}
}

func stricterProfile(a, b string) string {
	if profileRank(b) > profileRank(a) {
		return b
	}
	if a != "" {
		return a
	}
	return "balanced"
}

func maxInt(a, b int) int {
	if b > a {
		return b
	}
	return a
}

func toLowerSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		k := strings.ToLower(strings.TrimSpace(item))
		if k != "" {
			m[k] = true
		}
	}
	return m
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	return out
}

func mergeCustomRules(globalRules, repoRules []CustomRule) []CustomRule {
	out := append([]CustomRule(nil), globalRules...)
	seen := make(map[string]bool, len(globalRules))
	for _, r := range globalRules {
		seen[strings.ToLower(r.ID)] = true
	}
	for _, r := range repoRules {
		// Prevent a repo custom rule from shadowing a global custom rule with a weaker action.
		if seen[strings.ToLower(r.ID)] {
			continue
		}
		out = append(out, r)
	}
	return out
}
