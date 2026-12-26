package agents

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DetectAll is deliberately static. A matching configuration, a binary on
// PATH and a historic log line cannot attest to trust or current enforcement.
func DetectAll(homeDir, projectDir string) []AgentInfo {
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	if projectDir == "" {
		projectDir = "."
	}
	if real, err := filepath.EvalSymlinks(projectDir); err == nil && real != "" {
		projectDir = real
	}
	if real, err := filepath.EvalSymlinks(homeDir); err == nil {
		homeDir = real
	}
	var out []AgentInfo
	for _, s := range catalog {
		info := AgentInfo{ID: s.id, Name: s.name, Status: "manual", Trusted: "unknown", InstallMethod: s.method}
		for _, bin := range s.binaries {
			if _, err := exec.LookPath(bin); err == nil {
				info.Installed = true
				break
			}
		}
		if s.project != "" {
			s.inspect(&info, homeDir, projectDir)
		}
		out = append(out, info)
	}
	return out
}

func (s spec) inspect(info *AgentInfo, homeDir, projectDir string) {
	info.InstallMethod = fmt.Sprintf("fencectl install %s [--global] [--shadow] --dry-run", s.id)
	info.Status = "unconfigured"
	local, _ := s.path(projectDir, false)
	global, err := s.path(homeDir, true)
	if err != nil {
		info.Status = "misconfigured"
		info.StatusDetail = err.Error()
		return
	}
	info.ConfigPath = local
	for i, path := range []string{local, global} {
		if i == 1 && (local == global || homeDir == "") {
			continue
		}
		current, err := readSnapshot(path)
		var hit detected
		if err == nil && !current.exists {
			continue
		}
		if err == nil {
			if s.id == "pi" {
				hit.mode = ownedPi(current.data)
				hit.count = 1
				hit.invalid = hit.mode == ""
			} else {
				_, hit, err = s.modifyJSON(current.data, true, false)
			}
		}
		if err != nil || (hit.count > 0 && hit.invalid) {
			info.ConfigPath = path
			info.Status = "misconfigured"
			info.Configured = false
			info.StatusDetail = "Check file permissions, event, matcher, version and handler definition"
			return
		}
		if hit.count == 0 {
			continue
		}
		if info.Configured {
			info.Scope = "both"
			if info.Mode != hit.mode {
				info.Mode = "mixed"
			}
			info.StatusDetail = "Both project and global configs exist. Verify effective order in the client."
			continue
		}
		info.Status = "configured"
		info.Configured = true
		info.ConfigPath = path
		info.Mode = hit.mode
		info.Scope = []string{"project", "global"}[i]
		info.StatusDetail = "Static configuration only. Confirm activation in the client."
	}
	if s.id == "pi" && info.Configured && info.Scope != "global" {
		info.Trusted = "requires-trust"
		info.StatusDetail = "Review project trust in Pi. Unapproved project extensions may be skipped."
		if info.Scope == "both" {
			info.StatusDetail += " Also check the global extension."
		}
	}
	if s.id == "codex" && info.Configured {
		info.Trusted = "requires-trust"
		info.StatusDetail = "Review exact hook and trust in Codex /hooks. Activation is unverified."
		if codexHooksDisabled(global, projectDir) {
			info.Status = "misconfigured"
			info.Configured = false
			info.Trusted = "disabled"
			info.StatusDetail = "Codex hooks disabled in config.toml"
		}
	}
}

func codexHooksDisabled(globalPath, projectDir string) bool {
	candidates := []string{
		filepath.Join(filepath.Dir(globalPath), "config.toml"),
		filepath.Join(projectDir, ".codex", "config.toml"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		inFeatures := false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if idx := strings.Index(trimmed, "#"); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[:idx])
			}
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "[") {
				inFeatures = strings.EqualFold(trimmed, "[features]")
				continue
			}
			if !inFeatures {
				continue
			}
			if k, v, ok := strings.Cut(trimmed, "="); ok {
				lk := strings.ToLower(strings.TrimSpace(k))
				lv := strings.ToLower(strings.TrimSpace(v))
				if (lk == "hooks" || lk == "codex_hooks") && lv == "false" {
					return true
				}
			}
		}
	}
	return false
}
