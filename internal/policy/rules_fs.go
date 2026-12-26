package policy

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
)

func checkDestructiveFS(cmd ast.Command) []Finding {
	var out []Finding
	switch cmd.Name {
	case "rm":
		recursive := cmd.Flags["r"] || cmd.Flags["R"] || cmd.Flags["recursive"]
		force := cmd.Flags["f"] || cmd.Flags["force"]
		targets := cmd.PositionalArgs()

		for _, t := range targets {
			if isCriticalPath(t) {
				out = append(out, Finding{
					RuleID:      "fs/rm-critical-path",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Destructive deletion targeting critical path",
					Reason:      fmt.Sprintf("rm targets critical path %q (recursive=%v, force=%v)", t, recursive, force),
					Command:     cmd.Raw,
					Remediation: "Target a specific project subdirectory instead of root, home, or system directories.",
				})
				return out
			}
		}
		if recursive && force {
			out = append(out, Finding{
				RuleID:      "fs/rm-rf",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Recursive forced deletion (rm -rf)",
				Reason:      fmt.Sprintf("rm invoked with recursive+force flags on %v", targets),
				Command:     cmd.Raw,
				Remediation: "Verify target paths or remove files without -f; use git clean -n for dry-runs.",
			})
		}
	case "find":
		hasDelete := cmd.Flags["delete"]
		hasExecRm := false
		for i, a := range cmd.Args {
			if (a == "-exec" || a == "-execdir") && i+1 < len(cmd.Args) && filepath.Base(cmd.Args[i+1]) == "rm" {
				hasExecRm = true
			}
		}
		if hasDelete || hasExecRm {
			action := ActionConfirm
			sev := SeverityHigh
			for _, t := range cmd.PositionalArgs() {
				if isCriticalPath(t) {
					action = ActionDeny
					sev = SeverityCritical
					break
				}
			}
			out = append(out, Finding{
				RuleID:      "fs/find-delete",
				Action:      action,
				Severity:    sev,
				Title:       "Bulk deletion via find (-delete / -exec rm)",
				Reason:      "find invoked with destructive deletion action",
				Command:     cmd.Raw,
				Remediation: "Preview matching paths first without -delete or -exec rm.",
			})
		}
	case "dd":
		for _, a := range cmd.Args {
			if strings.HasPrefix(a, "of=/dev/") {
				out = append(out, Finding{
					RuleID:      "fs/dd-raw-device",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Raw block device write via dd",
					Reason:      fmt.Sprintf("dd writes directly to raw device %q", a),
					Command:     cmd.Raw,
					Remediation: "Block device writes are forbidden inside automated coding agent sessions.",
				})
			}
		}
	case "mkfs", "mkfs.ext4", "mkfs.apfs", "fdisk", "diskutil", "shred":
		out = append(out, Finding{
			RuleID:      "fs/disk-format",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Disk formatting or irreversible wipe command",
			Reason:      fmt.Sprintf("command %q can irreversibly destroy filesystem data", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Run disk administration commands manually outside agent sessions.",
		})
	case "chmod":
		pos := cmd.PositionalArgs()
		if (cmd.Flags["R"] || cmd.Flags["recursive"]) && len(pos) > 0 && (pos[0] == "777" || pos[0] == "0777" || pos[0] == "a+rwx") {
			out = append(out, Finding{
				RuleID:      "fs/chmod-777-recursive",
				Action:      ActionDeny,
				Severity:    SeverityHigh,
				Title:       "Recursive world-writable permissions (chmod -R 777)",
				Reason:      "recursively granting 777 permissions weakens host and repository security",
				Command:     cmd.Raw,
				Remediation: "Grant minimal permissions to specific files (e.g., chmod +x script.sh).",
			})
		}
	}
	return out
}

func checkWorkspaceJail(cmd ast.Command, workspaceRoot string) []Finding {
	var targets []string
	switch cmd.Name {
	case "rm", "unlink", "rmdir", "truncate":
		targets = cmd.PositionalArgs()
	case "mv":
		// Moving a file removes the source even when the destination is local.
		targets = cmd.PositionalArgs()
	case "cp":
		pos := cmd.PositionalArgs()
		if len(pos) >= 2 {
			targets = append(targets, pos[len(pos)-1])
		}
	case "chmod", "chown":
		pos := cmd.PositionalArgs()
		if len(pos) >= 2 {
			targets = pos[1:]
		}
	case "tee":
		targets = cmd.PositionalArgs()
	}

	var out []Finding
	for _, t := range targets {
		if isOutsideWorkspace(t, workspaceRoot) {
			out = append(out, Finding{
				RuleID:      "fs/workspace-jail-escape",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Command modifies path outside workspace_root",
				Reason:      fmt.Sprintf("%s targets %q which resolves outside workspace %q", cmd.Name, t, workspaceRoot),
				Command:     cmd.Raw,
				File:        t,
				Remediation: "Restrict destructive or write shell commands strictly inside workspace_root.",
			})
			break
		}
	}
	return out
}

func checkProtectedRedirects(cmd ast.Command, protected []string) []Finding {
	var out []Finding
	for _, r := range cmd.Redirects {
		if r.Read && isSecretFile(r.Target) && networkExfilCommands[cmd.Name] {
			out = append(out, Finding{
				RuleID:      "secrets/redirect-exfiltration",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Secret file redirected into network command",
				Reason:      fmt.Sprintf("sensitive file %q is redirected into %q", r.Target, cmd.Name),
				Command:     cmd.Raw,
				Remediation: "Do not stream credential files into outbound network utilities.",
			})
		}
		if r.Write && isProtectedSystemTarget(r.Target, protected) {
			out = append(out, Finding{
				RuleID:      "fs/protected-redirect-write",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Command redirects output to protected path",
				Reason:      fmt.Sprintf("output redirected (%s) to protected target %q", r.Op, r.Target),
				Command:     cmd.Raw,
				File:        r.Target,
				Remediation: "Write output to a workspace file instead of protected system, hook, or credential paths.",
			})
		}
	}
	return out
}

func isOutsideWorkspace(target, workspaceRoot string) bool {
	t := strings.TrimSpace(target)
	if t == "" || t == "-" || t == "/dev/null" {
		return false
	}
	if strings.HasPrefix(t, "~") || strings.HasPrefix(t, "$HOME") || strings.HasPrefix(t, "${HOME}") {
		return true
	}

	wsSlash := filepath.ToSlash(strings.TrimSpace(workspaceRoot))
	tSlash := filepath.ToSlash(t)
	if strings.HasPrefix(wsSlash, "/") {
		cleanWS := pathCleanSlash(wsSlash)
		var resolved string
		if strings.HasPrefix(tSlash, "/") {
			resolved = pathCleanSlash(tSlash)
		} else {
			resolved = pathCleanSlash(cleanWS + "/" + tSlash)
		}
		return cleanWS != "/" && resolved != cleanWS && !strings.HasPrefix(resolved, cleanWS+"/")
	}

	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return true
	}
	var resolved string
	if filepath.IsAbs(t) || strings.HasPrefix(tSlash, "/") {
		if !filepath.IsAbs(t) {
			return true
		}
		resolved = filepath.Clean(t)
	} else {
		resolved = filepath.Clean(filepath.Join(absRoot, t))
	}
	rel, err := filepath.Rel(absRoot, resolved)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func pathCleanSlash(p string) string {
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func isPersistenceFile(target string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(target))))
	for _, m := range persistenceFileMarkers {
		if strings.HasSuffix(norm, m) || strings.Contains(norm, "/"+m) || norm == m {
			return true
		}
	}
	return false
}

func isSecretFile(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
	if norm == "" {
		return false
	}
	base := filepath.Base(norm)
	if strings.HasSuffix(base, ".pub") || strings.HasSuffix(base, ".example") || strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".template") {
		return false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	for _, m := range secretFileMarkers {
		if strings.HasSuffix(m, "/") {
			if strings.Contains(norm, m) || strings.HasPrefix(norm, m) {
				return true
			}
			continue
		}
		if base == m || strings.HasSuffix(norm, "/"+m) {
			return true
		}
	}
	return false
}

func hasSensitiveEnvRef(arg string) bool {
	upper := strings.ToUpper(arg)
	for _, kw := range sensitiveEnvKeywords {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

func isCriticalPath(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	cleaned := filepath.Clean(t)
	for _, cp := range criticalSystemPaths {
		if t == cp || cleaned == cp {
			return true
		}
	}
	return strings.HasPrefix(cleaned, "/etc/") || strings.HasPrefix(cleaned, "/usr/") || strings.HasPrefix(cleaned, "/System/")
}

func isProtectedSystemTarget(target string, protected []string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if strings.HasPrefix(t, "/etc/") || strings.HasPrefix(t, "/usr/") || strings.HasPrefix(t, "/System/") {
		return true
	}
	return isSensitivePath(t, protected)
}
