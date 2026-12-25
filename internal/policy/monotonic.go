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
// policy without mutating caller-owned Config structs, guaranteeing the result is always
// at least as strict as `global`.
func MergeMonotonic(global, repo *Config) (*Config, []DowngradeAttempt) {
	if global == nil && repo == nil {
		return DefaultConfig(), nil
	}
	if global == nil {
		return cloneConfig(repo), nil
	}
	if repo == nil {
		return cloneConfig(global), nil
	}

	g := cloneConfig(global)
	r := cloneConfig(repo)
	_ = g.ApplyProfile()
	_ = r.ApplyProfile()

	apiVer := g.APIVersion
	if apiVer == "" {
		apiVer = r.APIVersion
	}

	out := &Config{
		APIVersion:     apiVer,
		Version:        maxInt(g.Version, r.Version),
		Profile:        stricterProfile(g.Profile, r.Profile),
		Mode:           stricterMode(g.Mode, r.Mode),
		Role:           stricterRole(g.Role, r.Role),
		DefaultAction:  MaxAction(g.DefaultAction, r.DefaultAction),
		FailClosed:     g.FailClosed || r.FailClosed,
		StrictConfirm:  g.StrictConfirm || r.StrictConfirm,
		AuditLogPath:   g.AuditLogPath,
		LockFilePath:   g.LockFilePath,
		DisabledPacks:  append([]string(nil), g.DisabledPacks...),
		DisabledRules:  append([]string(nil), g.DisabledRules...),
		ProtectedPaths: mergeUniqueStrings(g.ProtectedPaths, r.ProtectedPaths),
		CustomRules:    mergeCustomRules(g.CustomRules, r.CustomRules),
		WorkspaceRoot:  g.WorkspaceRoot,
	}
	if out.LockFilePath == "" {
		out.LockFilePath = r.LockFilePath
	}
	if out.LockFilePath == "" {
		out.LockFilePath = ".fencectl.lock"
	}

	var attempts []DowngradeAttempt

	if g.FailClosed && !r.FailClosed {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "fail_closed",
			Detail: "repository config tried to set fail_closed=false; preserved global fail_closed=true",
		})
	}

	if profileRank(r.Profile) < profileRank(g.Profile) {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "profile",
			Detail: fmt.Sprintf("repository config tried to downgrade profile %q -> %q; preserved %q", g.Profile, r.Profile, out.Profile),
		})
	}
	if g.StrictConfirm && !r.StrictConfirm {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "strict_confirm",
			Detail: "repository config tried to disable strict_confirm; preserved global strict_confirm=true",
		})
	}
	if !g.IsShadow() && r.IsShadow() {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "mode",
			Detail: "repository config tried to downgrade mode to shadow; preserved global enforce mode",
		})
	}
	if roleRank(r.Role) < roleRank(g.Role) {
		attempts = append(attempts, DowngradeAttempt{
			Field:  "role",
			Detail: fmt.Sprintf("repository config tried to weaken agent role %q -> %q; preserved %q", g.Role, r.Role, out.Role),
		})
	}

	globalDisabledRules := toLowerSet(g.DisabledRules)
	for _, rule := range r.DisabledRules {
		if !globalDisabledRules[strings.ToLower(strings.TrimSpace(rule))] {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "disabled_rules",
				Detail: fmt.Sprintf("repository config tried to disable rule %q; blocked by monotonic global policy", rule),
			})
		}
	}
	globalDisabledPacks := toLowerSet(g.DisabledPacks)
	for _, p := range r.DisabledPacks {
		if !globalDisabledPacks[strings.ToLower(strings.TrimSpace(p))] {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "disabled_packs",
				Detail: fmt.Sprintf("repository config tried to disable rule pack %q; blocked by monotonic global policy", p),
			})
		}
	}

	if r.WorkspaceRoot != "" {
		if g.WorkspaceRoot == "" {
			out.WorkspaceRoot = r.WorkspaceRoot
		} else if !isOutsideWorkspace(r.WorkspaceRoot, g.WorkspaceRoot) {
			out.WorkspaceRoot = r.WorkspaceRoot
		} else {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "workspace_root",
				Detail: fmt.Sprintf("repository workspace_root %q escapes global workspace_root %q; preserved global boundary", r.WorkspaceRoot, g.WorkspaceRoot),
			})
		}
	}

	return out, attempts
}

func cloneConfig(src *Config) *Config {
	if src == nil {
		return nil
	}
	cp := *src
	cp.DisabledPacks = append([]string(nil), src.DisabledPacks...)
	cp.DisabledRules = append([]string(nil), src.DisabledRules...)
	cp.ProtectedPaths = append([]string(nil), src.ProtectedPaths...)
	if len(src.CustomRules) > 0 {
		cp.CustomRules = make([]CustomRule, len(src.CustomRules))
		for i, cr := range src.CustomRules {
			cr.Commands = append([]string(nil), cr.Commands...)
			cr.RequireFlags = append([]string(nil), cr.RequireFlags...)
			cr.PathPrefixes = append([]string(nil), cr.PathPrefixes...)
			cp.CustomRules[i] = cr
		}
	}
	return &cp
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

func stricterMode(globalMode, repoMode string) string {
	gm := strings.ToLower(strings.TrimSpace(globalMode))
	rm := strings.ToLower(strings.TrimSpace(repoMode))
	if gm == "shadow" && rm == "enforce" {
		return "enforce"
	}
	if gm == "shadow" {
		return "shadow"
	}
	return "enforce"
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
