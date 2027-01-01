package cli

import (
	"fmt"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
)

// Preserve the inventory array and its unverified flags. A static preview
// never opens the audit history or treats earlier activity as current proof.
type doctorRow struct {
	agents.AgentInfo
	Policy          *doctorPolicy `json:"policy,omitempty"`
	LiveCheck       string        `json:"live_check,omitempty"`
	LiveTools       *doctorTools  `json:"live_tools,omitempty"`
	LiveUnavailable string        `json:"live_unavailable,omitempty"`
}

// Expected tools only. A later live result is scoped to that one session.
type doctorTools struct {
	Control    string `json:"control"`
	Restricted string `json:"restricted"`
}

type doctorPolicy struct {
	Role              string `json:"role"`
	Profile           string `json:"profile"`
	Mode              string `json:"mode"`
	ReviewEdits       bool   `json:"review_edits,omitempty"`
	BaseRole          string `json:"base_role,omitempty"`
	ReviewUnavailable string `json:"review_unavailable,omitempty"`
}

func inventory(home, dir string) ([]doctorRow, *doctorPolicy) {
	engine, _, err := loadRuntimeAt(dir, "", runtimeOverrides{})
	var effective *doctorPolicy
	if err == nil {
		cfg := engine.Config()
		effective = &doctorPolicy{Role: cfg.AgentRole(), Profile: cfg.Profile, Mode: "enforce"}
		if cfg.ReviewEdits {
			effective.ReviewEdits = true
			effective.BaseRole = cfg.Role
			if effective.BaseRole == "" {
				effective.BaseRole = "default"
			}
			if !cfg.OperatorReviewEnabled() {
				effective.ReviewUnavailable = "Operator replacement unavailable under the base role or default action. Keep the stricter policy in place."
			}
		}
		if effective.Role == "" {
			effective.Role = "default"
		}
		if cfg.IsShadow() {
			effective.Mode = "shadow"
		}
	}
	var rows []doctorRow
	for _, info := range agents.DetectAll(home, dir) {
		row := doctorRow{AgentInfo: info}
		if info.Status != "manual" {
			row.Policy = effective
		}
		if effective != nil && info.Configured {
			readonly := effective.Role == "readonly"
			plan, supported := newLivePlan(info.ID, probe.NewDir(), readonly)
			if supported {
				row.LiveUnavailable = hookBlocker(info)
				if row.LiveUnavailable == "" {
					row.LiveUnavailable = plan.policyBlocker(engine)
				}
			}
			if supported && row.LiveUnavailable == "" {
				row.LiveCheck = fmt.Sprintf("fencectl doctor --live %s", info.ID)
				row.LiveTools = &doctorTools{Control: plan.Tool, Restricted: plan.Tool}
				if readonly {
					row.LiveCheck += " --readonly"
					row.LiveTools.Control = plan.ControlTool
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, effective
}

func hookBlocker(info agents.AgentInfo) string {
	switch {
	case !info.Configured:
		return "No single active hook configuration was found. Run fencectl doctor and review the client settings."
	case info.Scope == "both":
		return "Hooks exist in both project and global settings. Review both definitions before choosing one scope."
	case info.Mode == "shadow":
		return "A shadow hook observes decisions without blocking. Check the intended mode in fencectl doctor."
	case info.Mode != "enforce" || (info.Scope != "project" && info.Scope != "global"):
		return "Unable to confirm one enforcing hook. Review the mode and scope in fencectl doctor."
	}
	return ""
}

func (p livePlan) policyBlocker(engine *policy.Engine) string {
	switch {
	case engine.Config().IsShadow():
		return "A shadow policy observes decisions without blocking. Review the active policy mode."
	case p.feasible(engine):
		return ""
	case p.Role == "readonly":
		return "This check requires an existing readonly role that permits the test read and blocks the write by role. Keep stricter restrictions in place."
	case engine.Config().AgentRole() == "readonly":
		return "Keep the readonly role and run fencectl doctor --live " + p.Client + " --readonly."
	default:
		return "The active policy cannot provide the required allowed and denied controls. Keep stricter restrictions in place."
	}
}
