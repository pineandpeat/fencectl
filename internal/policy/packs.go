package policy

import (
	"fmt"
	"strings"
)

// ProfileSpec documents a built-in security posture profile.
type ProfileSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Strict      bool   `json:"strict_confirm"`
}

// BuiltinProfiles returns the supported policy profiles for `.fencectl.yaml`.
func BuiltinProfiles() []ProfileSpec {
	return []ProfileSpec{
		{
			Name:        "balanced",
			Description: "Default developer posture: hard-deny critical attacks, prompt on high-risk actions (rm -rf, publish, reset --hard).",
			Strict:      false,
		},
		{
			Name:        "strict",
			Description: "Zero-trust autonomous agent posture: upgrades all confirm rules to hard DENY (no sudo, no rm -rf, no publish, no dynamic eval).",
			Strict:      true,
		},
		{
			Name:        "ci",
			Description: "Headless CI/CD posture: fail-closed, upgrades confirm rules to DENY, ideal for GitHub Actions and unattended Codex/Claude loops.",
			Strict:      true,
		},
	}
}

// ApplyProfile normalizes and applies profile defaults onto Config.
func (c *Config) ApplyProfile() error {
	p := strings.ToLower(strings.TrimSpace(c.Profile))
	if p == "" {
		c.Profile = "balanced"
		return nil
	}
	switch p {
	case "balanced":
		c.Profile = "balanced"
		return nil
	case "strict", "ci":
		c.Profile = p
		c.FailClosed = true
		c.StrictConfirm = true
		return nil
	default:
		return fmt.Errorf("unknown policy profile (supported: balanced, strict, ci)")
	}
}

// ValidateConfig checks Config semantics, apiVersion, profile validity, and custom rule regexes.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("nil config")
	}
	if api := strings.TrimSpace(cfg.APIVersion); api != "" && api != "fencectl/v1" {
		return fmt.Errorf("unsupported apiVersion (supported: fencectl/v1)")
	}
	if err := cfg.ApplyProfile(); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "" && mode != "enforce" && mode != "shadow" {
		return fmt.Errorf("invalid mode (expected enforce or shadow)")
	}
	if _, err := NormalizeRole(cfg.Role); err != nil {
		return err
	}
	if cfg.DefaultAction != "" && cfg.DefaultAction != ActionAllow && cfg.DefaultAction != ActionConfirm && cfg.DefaultAction != ActionDeny {
		return fmt.Errorf("invalid default_action (expected allow, confirm, or deny)")
	}
	if cfg.Version != 1 {
		return fmt.Errorf("unsupported policy version (expected 1)")
	}
	ids := map[string]bool{}
	for i, r := range cfg.CustomRules {
		id := strings.ToLower(strings.TrimSpace(r.ID))
		if id == "" || ids[id] {
			return fmt.Errorf("custom rule %d needs a unique ID", i+1)
		}
		ids[id] = true
		switch r.Action {
		case "", ActionAllow, ActionConfirm, ActionDeny:
		default:
			return fmt.Errorf("invalid action for custom rule %d", i+1)
		}
		switch r.Severity {
		case "", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		default:
			return fmt.Errorf("invalid severity for custom rule %d", i+1)
		}
	}
	_, err := NewEngine(cfg)
	return err
}
