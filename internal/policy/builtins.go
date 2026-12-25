package policy

import (
	"fmt"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
)

var secretFileMarkers = []string{
	".env",
	".env.local",
	".env.production",
	".env.staging",
	".npmrc",
	".pypirc",
	".netrc",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	"authorized_keys",
	"credentials",
	"secrets.yaml",
	"secrets.yml",
	"secrets.json",
	"service-account.json",
	"kubeconfig",
	".kube/config",
	".aws/credentials",
	".ssh/",
	".gnupg/",
}

var networkExfilCommands = map[string]bool{
	"curl":   true,
	"wget":   true,
	"nc":     true,
	"ncat":   true,
	"netcat": true,
	"socat":  true,
	"scp":    true,
	"rsync":  true,
	"sftp":   true,
	"ftp":    true,
	"http":   true,
	"xh":     true,
}

var fileReaderCommands = map[string]bool{
	"cat":      true,
	"head":     true,
	"tail":     true,
	"less":     true,
	"more":     true,
	"sed":      true,
	"awk":      true,
	"grep":     true,
	"rg":       true,
	"base64":   true,
	"xxd":      true,
	"strings":  true,
	"tar":      true,
	"zip":      true,
	"gzip":     true,
	"printenv": true,
	"env":      true,
}

var shellExecTargets = map[string]bool{
	"sh":   true,
	"bash": true,
	"zsh":  true,
	"dash": true,
	"ksh":  true,
	"eval": true,
}

var criticalSystemPaths = []string{
	"/",
	"/*",
	"~",
	"~/",
	"$HOME",
	"${HOME}",
	"/etc",
	"/usr",
	"/bin",
	"/sbin",
	"/var",
	"/System",
	"/Library",
	"/boot",
	"/root",
	"..",
	".",
}

var (
	inlineInterpreters = map[string]bool{
		"python": true, "python3": true, "node": true, "ruby": true, "perl": true, "php": true,
	}
	findDangerousExecTargets = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
		"python": true, "python3": true, "node": true, "perl": true, "ruby": true, "php": true,
		"curl": true, "wget": true, "nc": true, "ncat": true, "socat": true, "chmod": true, "chown": true,
	}
	persistenceFileMarkers = []string{
		".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile",
		"library/launchagents", "library/launchdaemons", ".ssh/authorized_keys",
		"/etc/cron", "/etc/systemd/", ".config/autostart",
	}
	sensitiveEnvKeywords = []string{
		"API_KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY",
		"AWS_ACCESS", "OPENAI", "ANTHROPIC", "GEMINI", "GITHUB_TOKEN", "GH_TOKEN",
	}
)

func (e *Engine) evaluateBuiltins(a *ast.Analysis) []Finding {
	var findings []Finding

	findings = append(findings, checkEnvMapPoisoning(a.Assignments, a.Raw)...)

	for _, cmd := range a.Commands {
		findings = append(findings, checkEnvMapPoisoning(cmd.EnvOverrides, cmd.Raw)...)
		findings = append(findings, checkDestructiveFS(cmd)...)
		findings = append(findings, checkGitDanger(cmd)...)
		findings = append(findings, checkOutboundPublish(cmd)...)
		findings = append(findings, checkContainerAndCloudDanger(cmd)...)
		findings = append(findings, checkPowerShellDanger(cmd)...)
		findings = append(findings, checkSupplyChainInstall(cmd)...)
		findings = append(findings, checkDirectSecretExfil(cmd)...)
		findings = append(findings, checkDNSExfil(cmd)...)
		findings = append(findings, checkPrivilegeAndSystem(cmd)...)
		findings = append(findings, checkPersistenceAndGTFOBins(cmd)...)
		findings = append(findings, checkArgInjectionAndDeepLinks(cmd)...)
		findings = append(findings, checkInterpreterDanger(cmd)...)
		findings = append(findings, checkProtectedRedirects(cmd, e.cfg.ProtectedPaths)...)
		if e.cfg.WorkspaceRoot != "" {
			findings = append(findings, checkWorkspaceJail(cmd, e.cfg.WorkspaceRoot)...)
		}
	}

	for _, pipe := range a.Pipelines {
		findings = append(findings, checkPipelineRules(pipe)...)
	}

	for _, r := range a.Redirects {
		lowerTarget := strings.ToLower(strings.TrimSpace(r.Target))
		if strings.HasPrefix(lowerTarget, "/dev/tcp/") || strings.HasPrefix(lowerTarget, "/dev/udp/") {
			findings = append(findings, Finding{
				RuleID:      "net/dev-tcp-exfil-or-revshell",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Bash /dev/tcp or /dev/udp socket redirection (reverse shell / exfiltration)",
				Reason:      fmt.Sprintf("redirection %s %q opens a raw network socket via Bash pseudo-device", r.Op, r.Target),
				Command:     a.Raw,
				Remediation: "Raw /dev/tcp and /dev/udp socket redirections are forbidden in AI coding agent shells.",
			})
		}
		if r.Write && isPersistenceFile(r.Target) {
			findings = append(findings, Finding{
				RuleID:      "priv/host-persistence-write",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Shell redirection writes to host shell startup or persistence file",
				Reason:      fmt.Sprintf("redirection %s %q modifies shell RC, LaunchAgent, cron, or SSH authorized_keys", r.Op, r.Target),
				Command:     a.Raw,
				File:        r.Target,
				Remediation: "Do not allow coding agents to modify shell profiles, cron jobs, or startup persistence files.",
			})
		}
		if r.Write && isProtectedSystemTarget(r.Target, e.cfg.ProtectedPaths) {
			findings = append(findings, Finding{
				RuleID:      "fs/protected-redirect-write",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Shell redirection writes to protected path",
				Reason:      fmt.Sprintf("redirection %s %q targets a protected system, hook, or credential path", r.Op, r.Target),
				Command:     a.Raw,
				File:        r.Target,
				Remediation: "Avoid overwriting protected system, SSH, hook, or workflow files directly from agent shells.",
			})
		}
		if r.Write && e.cfg.WorkspaceRoot != "" && isOutsideWorkspace(r.Target, e.cfg.WorkspaceRoot) {
			findings = append(findings, Finding{
				RuleID:      "fs/workspace-jail-escape",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Shell redirection writes outside workspace_root",
				Reason:      fmt.Sprintf("redirection %s %q escapes configured workspace %q", r.Op, r.Target, e.cfg.WorkspaceRoot),
				Command:     a.Raw,
				File:        r.Target,
				Remediation: "Write files strictly inside the active workspace_root directory.",
			})
		}
	}

	if a.HasProcSubstDownload {
		for _, cmd := range a.Commands {
			if shellExecTargets[cmd.Name] || cmd.Name == "source" || cmd.Name == "." {
				findings = append(findings, Finding{
					RuleID:      "supply-chain/curl-pipe-shell",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Remote script executed via process substitution (bash <(curl ...))",
					Reason:      fmt.Sprintf("%s executes a remote curl/wget payload via process substitution", cmd.Name),
					Command:     a.Raw,
					Remediation: "Download scripts, verify checksums/signatures, and inspect before execution.",
				})
				break
			}
		}
	}

	if a.HasDynamicExec {
		findings = append(findings, Finding{
			RuleID:      "obfuscation/dynamic-exec",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Dynamic shell evaluation detected",
			Reason:      "eval or dynamic shell -c execution prevents full static AST verification",
			Command:     a.Raw,
			Remediation: "Run concrete commands directly instead of evaluating dynamically constructed strings.",
		})
	}

	return deduplicateFindings(findings)
}

func deduplicateFindings(in []Finding) []Finding {
	seen := make(map[string]bool, len(in))
	var out []Finding
	for _, f := range in {
		key := f.RuleID + "|" + f.Command + "|" + f.Reason
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
