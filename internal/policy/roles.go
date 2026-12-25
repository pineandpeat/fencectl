package policy

import (
	"fmt"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
)

// RoleSpec documents a built-in multi-agent least-privilege role profile.
type RoleSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// BuiltinRoles returns the supported lightweight subagent role profiles.
func BuiltinRoles() []RoleSpec {
	return []RoleSpec{
		{
			Name:        "readonly",
			Description: "Strict read-only research/audit agent: blocks all file writes, mutating shell commands, and outbound network egress.",
		},
		{
			Name:        "reviewer",
			Description: "Code-review subagent: blocks all file writes, git commits, and git pushes while allowing read-only diff, lint, and test runs.",
		},
		{
			Name:        "coder",
			Description: "Workspace implementation subagent: allows local edits, builds, and tests, while denying git push, remote deploys, and package publishes.",
		},
	}
}

var (
	roleMutatingCommands = map[string]bool{
		"rm": true, "rmdir": true, "unlink": true, "mv": true, "cp": true,
		"chmod": true, "chown": true, "chgrp": true, "tee": true, "touch": true,
		"mkdir": true, "truncate": true, "dd": true, "ln": true, "install": true,
		"patch": true, "mktemp": true,
	}
	roleNetworkCommands = map[string]bool{
		"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
		"socat": true, "ssh": true, "scp": true, "sftp": true, "rsync": true,
		"ftp": true, "http": true, "xh": true, "dig": true, "nslookup": true, "host": true,
	}
	roleMutatingGitSubs = map[string]bool{
		"add": true, "commit": true, "push": true, "pull": true, "merge": true,
		"rebase": true, "reset": true, "checkout": true, "switch": true, "restore": true,
		"clean": true, "cherry-pick": true, "revert": true, "stash": true, "apply": true,
		"am": true, "tag": true, "branch": true,
	}
)

// NormalizeRole validates and canonicalizes a role name (empty means unrestricted default).
func NormalizeRole(role string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	switch r {
	case "", "readonly", "reviewer", "coder":
		return r, nil
	default:
		return "", fmt.Errorf("unknown agent role %q (supported: readonly, reviewer, coder)", role)
	}
}

func roleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "readonly":
		return 3
	case "reviewer":
		return 2
	case "coder":
		return 1
	default:
		return 0
	}
}

func stricterRole(a, b string) string {
	if roleRank(b) > roleRank(a) {
		return strings.ToLower(strings.TrimSpace(b))
	}
	return strings.ToLower(strings.TrimSpace(a))
}

func (e *Engine) evaluateRoleCommand(a *ast.Analysis) []Finding {
	role := strings.ToLower(strings.TrimSpace(e.cfg.Role))
	if role == "" {
		return nil
	}

	var out []Finding
	switch role {
	case "readonly", "reviewer":
		for _, r := range a.Redirects {
			if r.Write && !isDevNull(r.Target) {
				out = append(out, Finding{
					RuleID:      "role/" + role + "-write-blocked",
					Action:      ActionDeny,
					Severity:    SeverityHigh,
					Title:       fmt.Sprintf("Role %q forbids shell file write redirection", role),
					Reason:      fmt.Sprintf("redirection %s %q modifies files, which is denied under --role %s", r.Op, r.Target, role),
					Command:     a.Raw,
					File:        r.Target,
					Remediation: fmt.Sprintf("Run write operations in a coder/default session instead of --role %s.", role),
				})
				break
			}
		}
		for _, cmd := range a.Commands {
			if isRoleMutatingCommand(cmd) {
				out = append(out, Finding{
					RuleID:      "role/" + role + "-write-blocked",
					Action:      ActionDeny,
					Severity:    SeverityHigh,
					Title:       fmt.Sprintf("Role %q forbids mutating command %q", role, cmd.Name),
					Reason:      fmt.Sprintf("command %q modifies workspace or repository state under --role %s", cmd.Raw, role),
					Command:     cmd.Raw,
					Remediation: fmt.Sprintf("Use read-only inspection commands under --role %s.", role),
				})
			}
			if role == "readonly" && roleNetworkCommands[cmd.Name] {
				out = append(out, Finding{
					RuleID:      "role/readonly-egress-blocked",
					Action:      ActionDeny,
					Severity:    SeverityHigh,
					Title:       "Role \"readonly\" forbids outbound network command",
					Reason:      fmt.Sprintf("network command %q is blocked under --role readonly", cmd.Name),
					Command:     cmd.Raw,
					Remediation: "Perform network lookups outside --role readonly sessions.",
				})
			}
		}

	case "coder":
		for _, cmd := range a.Commands {
			if cmd.Name == "git" {
				sub, _ := extractGitSubcommand(cmd.Args)
				if sub == "push" {
					out = append(out, Finding{
						RuleID:      "role/coder-outbound-blocked",
						Action:      ActionDeny,
						Severity:    SeverityHigh,
						Title:       "Role \"coder\" forbids pushing directly to remote Git repositories",
						Reason:      "subagent running under --role coder may edit and commit locally, but cannot git push",
						Command:     cmd.Raw,
						Remediation: "Have a human or release step inspect local commits and push explicitly.",
					})
				}
			}
			pos := cmd.PositionalArgs()
			sub := ""
			if len(pos) > 0 {
				sub = strings.ToLower(pos[0])
			}
			if ((cmd.Name == "npm" || cmd.Name == "pnpm" || cmd.Name == "yarn" || cmd.Name == "cargo" || cmd.Name == "poetry" || cmd.Name == "uv") && sub == "publish") ||
				(cmd.Name == "twine" && sub == "upload") {
				out = append(out, Finding{
					RuleID:      "role/coder-outbound-blocked",
					Action:      ActionDeny,
					Severity:    SeverityHigh,
					Title:       "Role \"coder\" forbids public package publishing",
					Reason:      fmt.Sprintf("%s %s is blocked under --role coder", cmd.Name, sub),
					Command:     cmd.Raw,
					Remediation: "Publish packages from an explicit human-approved release step.",
				})
			}
		}
	}
	return out
}

func (e *Engine) evaluateRoleToolCall(toolName string) []Finding {
	role := strings.ToLower(strings.TrimSpace(e.cfg.Role))
	if role == "" {
		return nil
	}
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	switch role {
	case "readonly":
		if isWriteTool(lowerTool) {
			return []Finding{{
				RuleID:      "role/readonly-write-blocked",
				Action:      ActionDeny,
				Severity:    SeverityHigh,
				Title:       "Role \"readonly\" forbids mutating file tool",
				Reason:      fmt.Sprintf("tool %q modifies files and is denied under --role readonly", toolName),
				Command:     "tool:" + toolName,
				Remediation: "Use read-only tools under --role readonly.",
			}}
		}
		if isNetworkTool(lowerTool) {
			return []Finding{{
				RuleID:      "role/readonly-egress-blocked",
				Action:      ActionDeny,
				Severity:    SeverityHigh,
				Title:       "Role \"readonly\" forbids outbound network tool",
				Reason:      fmt.Sprintf("network tool %q is denied under --role readonly", toolName),
				Command:     "tool:" + toolName,
				Remediation: "Avoid external web/network calls under --role readonly.",
			}}
		}
	case "reviewer":
		if isWriteTool(lowerTool) {
			return []Finding{{
				RuleID:      "role/reviewer-write-blocked",
				Action:      ActionDeny,
				Severity:    SeverityHigh,
				Title:       "Role \"reviewer\" forbids file modification tool",
				Reason:      fmt.Sprintf("tool %q modifies files and is denied under --role reviewer", toolName),
				Command:     "tool:" + toolName,
				Remediation: "Review subagents should report findings instead of mutating repository files.",
			}}
		}
	}
	return nil
}

func isRoleMutatingCommand(cmd ast.Command) bool {
	if roleMutatingCommands[cmd.Name] {
		return true
	}
	if cmd.Name == "sed" && (cmd.Flags["i"] || cmd.Flags["in-place"]) {
		return true
	}
	if cmd.Name == "git" {
		sub, _ := extractGitSubcommand(cmd.Args)
		return roleMutatingGitSubs[sub]
	}
	pos := cmd.PositionalArgs()
	if len(pos) > 0 {
		sub := strings.ToLower(pos[0])
		switch cmd.Name {
		case "npm", "pnpm", "yarn", "bun":
			return sub == "install" || sub == "i" || sub == "add" || sub == "remove" || sub == "uninstall" || sub == "publish"
		case "pip", "pip3":
			return sub == "install" || sub == "uninstall"
		case "cargo":
			return sub == "add" || sub == "install" || sub == "publish"
		}
	}
	return false
}

func isDevNull(target string) bool {
	t := strings.TrimSpace(target)
	return t == "/dev/null" || strings.EqualFold(t, "nul")
}
