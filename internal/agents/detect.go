package agents

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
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
	if !info.Configured {
		return
	}
	var disabled bool
	switch s.id {
	case "codex":
		info.Trusted = "requires-trust"
		info.StatusDetail = "Review exact hook and trust in Codex /hooks. Activation is unverified."
		disabled, err = codexHooksDisabled(global, projectDir)
	case "claude":
		disabled, err = claudeHooksDisabled(global, local)
	}
	if err != nil || disabled {
		info.Status = "misconfigured"
		info.Configured = false
		info.StatusDetail = "Could not inspect the client's hook settings. Check syntax, permissions and file type."
		if disabled {
			info.Trusted = "disabled"
			info.StatusDetail = "Hooks disabled in client settings"
		}
	}
}

// Read the same bounded regular files as the installer. A static check
// cannot see the host's actual session, CLI flags or managed settings.
func claudeHooksDisabled(global, local string) (bool, error) {
	disabled := false
	for _, path := range []string{global, local, filepath.Join(filepath.Dir(local), "settings.local.json")} {
		f, err := readSnapshot(path)
		if err != nil {
			return false, err
		}
		if !f.exists {
			continue
		}
		root, err := readObject(f.data)
		if err != nil {
			return false, err
		}
		if v, ok := root["disableAllHooks"]; ok {
			b, ok := v.(bool)
			if !ok {
				return false, fmt.Errorf("invalid disableAllHooks")
			}
			disabled = b
		}
	}
	return disabled, nil
}

func codexHooksDisabled(globalPath, projectDir string) (bool, error) {
	for _, path := range []string{filepath.Join(filepath.Dir(globalPath), "config.toml"), filepath.Join(projectDir, ".codex", "config.toml")} {
		f, err := readSnapshot(path)
		if err != nil {
			return false, err
		}
		if !f.exists {
			continue
		}
		var config struct {
			Features struct {
				Hooks  *bool `toml:"hooks"`
				Legacy *bool `toml:"codex_hooks"`
			} `toml:"features"`
		}
		if err := toml.Unmarshal(f.data, &config); err != nil {
			return false, err
		}
		// The project may not be trusted. If either file opts out, require
		// the operator to inspect the effective session before probing.
		flags := config.Features
		if (flags.Hooks != nil && !*flags.Hooks) || (flags.Legacy != nil && !*flags.Legacy) {
			return true, nil
		}
	}
	return false, nil
}
