package agents

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/scanner"
)

// DeepAuditReport records inspection of selected files in the user profile.
type DeepAuditReport struct {
	Coverage        string           `json:"coverage"`
	HomeDir         string           `json:"home_dir"`
	ProjectDir      string           `json:"project_dir"`
	Agents          []AgentInfo      `json:"agents"`
	DetectedCount   int              `json:"detected_count"`
	ConfiguredCount int              `json:"configured_count"`
	Skipped         []string         `json:"skipped,omitempty"`
	ProtectedCount  int              `json:"protected_count"`
	ConfigsAudited  int              `json:"configs_audited"`
	Findings        []policy.Finding `json:"findings,omitempty"`
	Score           int              `json:"score"`
	Grade           string           `json:"grade"`
	Recommendations []string         `json:"recommendations,omitempty"`
}

// RunDeepAudit inventories project and global hook configuration. Only the
// selected user profile files are scanned and contribute to its file score.
func RunDeepAudit(homeDir, projectDir string, engine *policy.Engine) *DeepAuditReport {
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	if root, err := filepath.EvalSymlinks(homeDir); err == nil {
		homeDir = root
	}
	if engine == nil {
		engine, _ = policy.NewEngine(policy.DefaultConfig())
	}

	infos := DetectAll(homeDir, projectDir)
	rep := &DeepAuditReport{
		HomeDir:    homeDir,
		ProjectDir: projectDir,
		Agents:     infos,
	}

	for _, info := range infos {
		if info.Installed {
			rep.DetectedCount++
		}
		if info.Configured {
			rep.ConfiguredCount++
		}
		if info.Protected {
			rep.ProtectedCount++
		}
	}

	globalTargets := []struct {
		rel  string
		kind string // json, toml, tsdir
	}{
		{".claude/settings.json", "json"},
		{".claude/settings.local.json", "json"},
		{".claude.json", "json"},
		{".codex/config.toml", "toml"},
		{".codex/hooks.json", "json"},
		{".gemini/settings.json", "json"},
		{".gemini/config/hooks.json", "json"},
		{".gemini/config/mcp_config.json", "json"},
		{".cursor/hooks.json", "json"},
		{".cursor/mcp.json", "json"},
		{".codeium/windsurf/mcp_config.json", "json"},
		{".config/opencode/opencode.json", "json"},
		{".t3/userdata/settings.json", "json"},
		{".grok/settings.json", "json"},
		{".grok/config.toml", "toml"},
		{".pi/agent/settings.json", "json"},
		{".pi/agent/extensions", "tsdir"},
	}

	for _, tgt := range globalTargets {
		full, pathErr := globalFile(homeDir, tgt.rel)
		label := tgt.rel
		if pathErr == nil && full != filepath.Join(homeDir, filepath.FromSlash(tgt.rel)) {
			label = filepath.ToSlash(full)
		}
		display := "~/" + tgt.rel
		if label != tgt.rel {
			display = label
		}
		skipped := func() { rep.Skipped = append(rep.Skipped, label) }
		if pathErr != nil || homeDir == "" {
			skipped()
			continue
		}
		if tgt.kind == "tsdir" {
			entries, err := os.ReadDir(full)
			if err != nil {
				if !os.IsNotExist(err) {
					skipped()
				}
				continue
			}
			for _, ent := range entries {
				if ent.IsDir() || (!strings.HasSuffix(ent.Name(), ".ts") && !strings.HasSuffix(ent.Name(), ".js")) {
					continue
				}
				p := filepath.Join(full, ent.Name())
				f, err := readSnapshot(p)
				raw := f.data
				if err != nil || !f.exists {
					skipped()
					continue
				}
				rep.ConfigsAudited++
				display := display + "/" + ent.Name()
				// Skip fencectl's own thin guard extension
				if ent.Name() == "fencectl-guard.ts" && ownedPi(raw) != "" {
					continue
				}
				for _, f := range scanner.ScanPiExtension(display, string(raw)) {
					if f.RuleID == "config/pi-extension-suspicious-io" {
						rep.Findings = append(rep.Findings, f)
					}
				}
			}
			continue
		}

		f, err := readSnapshot(full)
		if err != nil {
			skipped()
			continue
		}
		if !f.exists {
			continue
		}
		rawBytes := f.data
		rep.ConfigsAudited++
		text := string(rawBytes)

		// 1. Plaintext secret check in global agent configs (never prints the secret itself)
		if res := redact.Text(text); res.Total > 0 {
			types := make([]string, 0, len(res.Matches))
			for _, m := range res.Matches {
				types = append(types, fmt.Sprintf("%s(x%d)", m.Type, m.Count))
			}
			rep.Findings = append(rep.Findings, policy.Finding{
				RuleID:      "host/plaintext-secret-in-config",
				Action:      policy.ActionConfirm,
				Severity:    policy.SeverityHigh,
				Title:       "Plaintext credential hardcoded in global AI agent config",
				Reason:      fmt.Sprintf("detected %d plaintext secret(s): %s", res.Total, strings.Join(types, ", ")),
				File:        display,
				Remediation: "Move API keys out of global JSON/TOML configs into OS keychain or scoped env vars.",
			})
		}

		// 2. Invisible Unicode steganography
		rep.Findings = append(rep.Findings, scanner.ScanInvisibleUnicode(display, text)...)

		// 3. Config-specific security checks (BASE_URL hijacks, approval bypass, unpinned npx MCP, external MCP)
		if tgt.kind == "json" {
			findings, complete := scanner.InspectJSONConfig(display, text, engine)
			rep.Findings = append(rep.Findings, findings...)
			if !complete {
				rep.ConfigsAudited--
				skipped()
			}
		} else {
			rep.Findings = append(rep.Findings, scanner.ScanRawTOMLOrYAMLConfig(display, text)...)
		}
	}

	// Omit a letter grade for an empty or incomplete inspection.
	score := 100
	if len(rep.Skipped) > 0 {
		rep.Recommendations = append(rep.Recommendations, "Incomplete inspection. Resolve skipped paths before relying on the results.")
	}
	for _, f := range rep.Findings {
		switch f.Severity {
		case policy.SeverityCritical:
			score -= 20
		case policy.SeverityHigh:
			score -= 10
		case policy.SeverityMedium:
			score -= 5
		default:
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}

	rep.Findings = policy.PublicFindings(rep.Findings)
	rep.Grade = "unrated"
	switch {
	case len(rep.Skipped) != 0:
		rep.Coverage = "incomplete"
	case rep.ConfigsAudited == 0:
		rep.Coverage = "no-targets"
		rep.Recommendations = append(rep.Recommendations, "No supported global config files found. Check the selected profile.")
	default:
		rep.Coverage = "complete"
		rep.Score = score
		rep.Grade = scoreToGrade(score)
	}

	if len(rep.Findings) > 0 {
		rep.Recommendations = append(rep.Recommendations, "Review findings above and wrap third-party MCP servers with `fencectl mcp-proxy --redact`.")
	}
	if len(rep.Recommendations) == 0 {
		rep.Recommendations = append(rep.Recommendations, "No findings in inspected files. Test actual client enforcement separately.")
	}

	return rep
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	default:
		return "F"
	}
}
