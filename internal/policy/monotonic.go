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

// LoadEffectiveConfig treats automatically discovered project files as
// additive. Explicit --config is operator-selected. An existing user policy
// still sets the floor, including for an explicit file.
func LoadEffectiveConfig(globalPath, repoPath string) (*Config, []DowngradeAttempt, error) {
	return LoadEffectiveConfigAt(".", globalPath, repoPath)
}

// LoadEffectiveConfigAt selects a directory for discovery without treating
// the file found there as a trusted, operator-supplied path.
func LoadEffectiveConfigAt(dir, globalPath, repoPath string) (*Config, []DowngradeAttempt, error) {
	explicit := repoPath != ""
	present := func(path string) (bool, error) {
		if path == "" {
			return false, nil
		}
		_, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return false, nil
		}
		return err == nil, err
	}
	if globalPath == "" {
		path := DefaultGlobalPolicyPath()
		found, err := present(path)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect user policy: %w", err)
		}
		if found {
			globalPath = path
		}
	}
	var baseline *Config
	if globalPath != "" {
		user, err := LoadConfig(globalPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load user policy: %w", err)
		}
		baseline = user
	} else if !explicit {
		baseline = DefaultConfig()
	}
	if !explicit {
		path := filepath.Join(dir, ".fencectl.yaml")
		found, err := present(path)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect project policy: %w", err)
		}
		if !found {
			return baseline, nil, nil
		}
		repoPath = path
	}
	project, err := LoadConfig(repoPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load project policy: %w", err)
	}
	if baseline == nil {
		return project, nil, nil
	}
	merged, attempts := MergeMonotonic(baseline, project)
	if project.AuditLogPath != "" && project.AuditLogPath != merged.AuditLogPath {
		attempts = append(attempts, DowngradeAttempt{"audit_log_path", "kept the user audit destination"})
	}
	if project.LockFilePath != "" && project.LockFilePath != ".fencectl.lock" && project.LockFilePath != merged.LockFilePath {
		attempts = append(attempts, DowngradeAttempt{"lock_file_path", "kept the user lock file location"})
	}
	return merged, attempts, nil
}

// Constrain applies flags only after validating them. A narrower workspace
// is relative to the invocation directory, just like the sandbox argument.
func (c *Config) Constrain(workspace, profile, role string) error {
	next := *c
	if strings.TrimSpace(role) != "" {
		normalized, err := NormalizeRole(role)
		if err != nil {
			return err
		}
		next.Role = stricterRole(c.Role, normalized)
	}
	if strings.TrimSpace(profile) != "" {
		requested := Config{Profile: profile}
		if err := requested.ApplyProfile(); err != nil {
			return err
		}
		next.Profile = stricterProfile(c.Profile, requested.Profile)
	}
	if strings.TrimSpace(workspace) != "" {
		if c.WorkspaceRoot != "" && !withinRoot(workspace, c.WorkspaceRoot) {
			return fmt.Errorf("requested workspace must be inside the configured root")
		}
		next.WorkspaceRoot = workspace
	}
	*c = next
	return nil
}

func withinRoot(target, root string) bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	// Resolve existing directories as well as checking lexical containment.
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	base, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return absRoot == absTarget
	}
	child, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return false
	}
	rel, err = filepath.Rel(base, child)
	return err == nil && filepath.IsLocal(rel)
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
		ReviewEdits:    g.ReviewEdits || r.ReviewEdits,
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
				Detail: "kept user policy limits",
			})
		}
	}
	globalDisabledPacks := toLowerSet(g.DisabledPacks)
	for _, p := range r.DisabledPacks {
		if !globalDisabledPacks[strings.ToLower(strings.TrimSpace(p))] {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "disabled_packs",
				Detail: "kept user policy limits",
			})
		}
	}

	if r.WorkspaceRoot != "" {
		if g.WorkspaceRoot == "" {
			out.WorkspaceRoot = r.WorkspaceRoot
		} else if withinRoot(r.WorkspaceRoot, g.WorkspaceRoot) {
			out.WorkspaceRoot = r.WorkspaceRoot
		} else {
			attempts = append(attempts, DowngradeAttempt{
				Field:  "workspace_root",
				Detail: "kept user policy limits",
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
