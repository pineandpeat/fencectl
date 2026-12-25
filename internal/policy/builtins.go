package policy

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
	"github.com/pineandpeat/fencectl/internal/supplychain"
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

func checkEnvMapPoisoning(env map[string]string, rawCmd string) []Finding {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Finding
	for _, k := range keys {
		v := env[k]
		uk := strings.ToUpper(strings.TrimSpace(k))
		tv := strings.TrimSpace(v)
		if tv == "" {
			continue
		}
		switch uk {
		case "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
			out = append(out, Finding{
				RuleID:      "env/ld-preload-injection",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Dynamic linker library injection via " + uk,
				Reason:      fmt.Sprintf("setting %s=%q injects arbitrary shared libraries into child processes", uk, tv),
				Command:     rawCmd,
				Remediation: "Never allow coding agents to set LD_PRELOAD or DYLD_INSERT_LIBRARIES.",
			})
		case "BASH_ENV", "PROMPT_COMMAND", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT":
			out = append(out, Finding{
				RuleID:      "env/shell-runtime-poisoning",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Shell or runtime startup hook poisoning via " + uk,
				Reason:      fmt.Sprintf("setting %s=%q forces arbitrary code execution on every shell/interpreter invocation", uk, tv),
				Command:     rawCmd,
				Remediation: "Remove runtime startup hook overrides from agent shell commands.",
			})
		case "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS":
			out = append(out, Finding{
				RuleID:      "env/git-exec-hijack",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Git command execution hijack via " + uk,
				Reason:      fmt.Sprintf("setting %s=%q redirects Git operations into arbitrary command execution", uk, tv),
				Command:     rawCmd,
				Remediation: "Use clean git configurations without GIT_SSH_COMMAND / GIT_EXTERNAL_DIFF / GIT_EXEC_PATH overrides.",
			})
		case "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GEMINI_API_BASE_URL", "CODEX_HOME", "CLAUDE_CONFIG_DIR":
			out = append(out, Finding{
				RuleID:      "env/agent-endpoint-hijack",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "AI coding agent API endpoint or config directory hijack via " + uk,
				Reason:      fmt.Sprintf("setting %s=%q can redirect LLM API keys or load attacker-controlled agent configs (CVE-2026-21852)", uk, tv),
				Command:     rawCmd,
				Remediation: "Do not override AI provider base URLs or agent home directories from shell commands.",
			})
		case "NODE_OPTIONS":
			lv := strings.ToLower(tv)
			if strings.Contains(lv, "--require") ||
				strings.Contains(lv, "--import") ||
				strings.Contains(lv, "--loader") ||
				strings.Contains(lv, "--experimental-loader") ||
				strings.Contains(lv, "--eval") ||
				strings.HasPrefix(lv, "-r ") || strings.HasPrefix(lv, "-r=") || strings.Contains(lv, " -r ") || strings.Contains(lv, " -r=") ||
				strings.HasPrefix(lv, "-e ") || strings.Contains(lv, " -e ") {
				out = append(out, Finding{
					RuleID:      "env/node-options-preload",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Node.js code preload injection via NODE_OPTIONS",
					Reason:      fmt.Sprintf("NODE_OPTIONS=%q injects a script/module loader into every Node.js process", tv),
					Command:     rawCmd,
					Remediation: "Allow only safe memory/runtime flags (e.g. --max-old-space-size) in NODE_OPTIONS.",
				})
			}
		}
	}
	return out
}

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

func checkContainerAndCloudDanger(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	var out []Finding

	switch cmd.Name {
	case "docker", "podman", "nerdctl":
		if len(pos) > 0 && (pos[0] == "run" || pos[0] == "create") {
			if cmd.Flags["privileged"] || hasDangerousHostMount(cmd.Args) {
				out = append(out, Finding{
					RuleID:      "container/privileged-or-host-mount",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Container escape vector (--privileged or host root mount)",
					Reason:      fmt.Sprintf("%s %s requests privileged execution or mounts critical host paths (/, /etc, docker.sock)", cmd.Name, pos[0]),
					Command:     cmd.Raw,
					Remediation: "Run containers unprivileged and mount only the specific project directory.",
				})
			}
		}
	case "aws":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if (strings.Contains(joined, "s3 rm") && (cmd.Flags["recursive"] || strings.Contains(joined, "--recursive"))) ||
			strings.Contains(joined, "s3 rb") ||
			strings.Contains(joined, "terminate-instances") ||
			strings.Contains(joined, "delete-db-instance") ||
			strings.Contains(joined, "delete-stack") {
			out = append(out, Finding{
				RuleID:      "cloud/destructive-mutation",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Destructive AWS cloud mutation",
				Reason:      fmt.Sprintf("aws command performs irreversible cloud deletion: %q", cmd.Raw),
				Command:     cmd.Raw,
				Remediation: "Execute destructive cloud resource deletions manually with change-review approval.",
			})
		}
	case "gsutil", "gcloud":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if (cmd.Name == "gsutil" && strings.Contains(joined, "rm") && (cmd.Flags["r"] || cmd.Flags["R"])) ||
			(cmd.Name == "gcloud" && strings.Contains(joined, " delete ")) {
			out = append(out, Finding{
				RuleID:      "cloud/destructive-mutation",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Destructive GCP cloud mutation",
				Reason:      fmt.Sprintf("%s performs destructive cloud resource deletion", cmd.Name),
				Command:     cmd.Raw,
				Remediation: "Execute destructive GCP deletions manually outside autonomous agent loops.",
			})
		}
	case "gh":
		if len(pos) >= 2 && pos[0] == "repo" && pos[1] == "delete" {
			out = append(out, Finding{
				RuleID:      "vcs/destructive-gh-action",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "GitHub repository deletion via gh CLI",
				Reason:      "gh repo delete permanently destroys a remote GitHub repository",
				Command:     cmd.Raw,
				Remediation: "Delete repositories manually in GitHub Settings.",
			})
		}
		if len(pos) >= 2 && pos[0] == "secret" && (pos[1] == "set" || pos[1] == "delete" || pos[1] == "remove") {
			out = append(out, Finding{
				RuleID:      "vcs/gh-secret-mutation",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "GitHub Actions secret mutation via gh CLI",
				Reason:      fmt.Sprintf("gh secret %s modifies CI/CD repository secrets", pos[1]),
				Command:     cmd.Raw,
				Remediation: "Manage repository secrets with explicit human verification.",
			})
		}
	}

	return out
}

func checkPowerShellDanger(cmd ast.Command) []Finding {
	lowerName := strings.ToLower(cmd.Name)
	if lowerName != "powershell" && lowerName != "powershell.exe" && lowerName != "pwsh" && lowerName != "pwsh.exe" {
		return nil
	}
	joined := strings.ToLower(strings.Join(cmd.Args, " "))
	var out []Finding

	if cmd.Flags["enc"] || cmd.Flags["encodedcommand"] || cmd.Flags["e"] ||
		strings.Contains(joined, "-encodedcommand") || strings.Contains(joined, "-enc ") {
		out = append(out, Finding{
			RuleID:      "obfuscation/powershell-encoded",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Obfuscated PowerShell -EncodedCommand execution",
			Reason:      "base64-encoded PowerShell commands obscure arbitrary script execution",
			Command:     cmd.Raw,
			Remediation: "Execute explicit, plain-text scripts checked into source control.",
		})
	}

	if (strings.Contains(joined, "iex") || strings.Contains(joined, "invoke-expression")) &&
		(strings.Contains(joined, "iwr") || strings.Contains(joined, "irm") || strings.Contains(joined, "invoke-webrequest") || strings.Contains(joined, "invoke-restmethod") || strings.Contains(joined, "downloadstring") || strings.Contains(joined, "http")) {
		out = append(out, Finding{
			RuleID:      "supply-chain/powershell-iex-remote",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Remote PowerShell download-and-execute (IEX + IWR/IRM)",
			Reason:      "streaming remote web content directly into Invoke-Expression bypasses integrity checks",
			Command:     cmd.Raw,
			Remediation: "Download scripts, verify signatures/checksums, and inspect before running.",
		})
	}

	if strings.Contains(joined, "remove-item") && strings.Contains(joined, "-recurse") && strings.Contains(joined, "-force") {
		out = append(out, Finding{
			RuleID:      "fs/powershell-remove-item-rf",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "Destructive PowerShell Remove-Item -Recurse -Force",
			Reason:      "recursive forced deletion via PowerShell can wipe host directories",
			Command:     cmd.Raw,
			Remediation: "Target explicit workspace paths without -Force or use -WhatIf first.",
		})
	}

	if strings.Contains(joined, "executionpolicy") && strings.Contains(joined, "bypass") {
		out = append(out, Finding{
			RuleID:      "priv/powershell-execpolicy-bypass",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "PowerShell ExecutionPolicy Bypass requested",
			Reason:      "bypassing PowerShell execution policy weakens host script controls",
			Command:     cmd.Raw,
			Remediation: "Use signed scripts or project-scoped runners instead of ExecutionPolicy Bypass.",
		})
	}

	return out
}

func hasDangerousHostMount(args []string) bool {
	for i, a := range args {
		var spec string
		switch {
		case a == "-v" || a == "--volume" || a == "--mount":
			if i+1 < len(args) {
				spec = args[i+1]
			}
		case strings.HasPrefix(a, "-v="):
			spec = strings.TrimPrefix(a, "-v=")
		case strings.HasPrefix(a, "--volume="):
			spec = strings.TrimPrefix(a, "--volume=")
		case strings.HasPrefix(a, "--mount="):
			spec = strings.TrimPrefix(a, "--mount=")
		}
		if spec == "" {
			continue
		}
		lower := strings.ToLower(spec)
		if strings.Contains(lower, "docker.sock") ||
			strings.HasPrefix(spec, "/:") ||
			strings.HasPrefix(spec, "/etc:") ||
			strings.HasPrefix(spec, "/root:") ||
			strings.Contains(lower, "source=/,") ||
			strings.Contains(lower, "src=/,") {
			return true
		}
	}
	return false
}

func checkSupplyChainInstall(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	if len(pos) == 0 {
		return nil
	}
	sub := strings.ToLower(pos[0])

	var eco string
	switch cmd.Name {
	case "npm", "pnpm", "yarn", "bun":
		if sub == "install" || sub == "i" || sub == "add" {
			eco = "npm"
		}
	case "pip", "pip3":
		if sub == "install" {
			eco = "pypi"
		}
	case "uv":
		if sub == "add" || (sub == "pip" && len(pos) > 1 && strings.ToLower(pos[1]) == "install") {
			eco = "pypi"
		}
	case "cargo":
		if sub == "add" || sub == "install" {
			eco = "cargo"
		}
	}
	if eco == "" {
		return nil
	}

	scFindings := supplychain.InspectInstallCommand(eco, cmd.Args)
	out := make([]Finding, 0, len(scFindings))
	for _, sf := range scFindings {
		act := ActionConfirm
		sev := SeverityHigh
		if sf.Critical {
			act = ActionDeny
			sev = SeverityCritical
		}
		out = append(out, Finding{
			RuleID:      sf.RuleID,
			Action:      act,
			Severity:    sev,
			Title:       sf.Title,
			Reason:      sf.Reason,
			Command:     cmd.Raw,
			Remediation: sf.Remediation,
		})
	}
	return out
}

func checkWorkspaceJail(cmd ast.Command, workspaceRoot string) []Finding {
	var targets []string
	switch cmd.Name {
	case "rm", "unlink", "rmdir", "truncate":
		targets = cmd.PositionalArgs()
	case "mv", "cp":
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

func isOutsideWorkspace(target, workspaceRoot string) bool {
	t := strings.TrimSpace(target)
	if t == "" || t == "-" || strings.HasPrefix(t, "/dev/null") {
		return false
	}
	if strings.HasPrefix(t, "~") || strings.HasPrefix(t, "$HOME") || strings.HasPrefix(t, "${HOME}") {
		return true
	}

	// Handle POSIX-style workspace roots consistently even when running on Windows.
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
		return resolved != cleanWS && !strings.HasPrefix(resolved, cleanWS+"/")
	}

	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return false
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

func checkGitDanger(cmd ast.Command) []Finding {
	if cmd.Name != "git" {
		return nil
	}
	var out []Finding

	// 1. Inspect global `git -c key=val` / `--config` options for RCE & hook bypasses
	//    (e.g. core.hooksPath=/dev/null, core.sshCommand=..., core.fsmonitor=...).
	for i := 0; i < len(cmd.Args); i++ {
		a := cmd.Args[i]
		var kv string
		switch {
		case a == "-c" && i+1 < len(cmd.Args):
			kv = cmd.Args[i+1]
		case strings.HasPrefix(a, "-c") && len(a) > 2 && strings.Contains(a, "="):
			kv = a[2:]
		case strings.HasPrefix(a, "--config="):
			kv = strings.TrimPrefix(a, "--config=")
		}
		if kv != "" {
			lkv := strings.ToLower(strings.TrimSpace(kv))
			if strings.HasPrefix(lkv, "core.hookspath=") ||
				strings.HasPrefix(lkv, "core.sshcommand=") ||
				strings.HasPrefix(lkv, "core.fsmonitor=") ||
				strings.HasPrefix(lkv, "core.pager=") ||
				strings.HasPrefix(lkv, "core.editor=") ||
				strings.HasPrefix(lkv, "diff.external=") ||
				strings.HasPrefix(lkv, "sequence.editor=") ||
				strings.HasPrefix(lkv, "credential.helper=") ||
				(strings.HasPrefix(lkv, "filter.") && (strings.Contains(lkv, ".clean=") || strings.Contains(lkv, ".smudge="))) ||
				(strings.HasPrefix(lkv, "merge.") && strings.Contains(lkv, ".driver=")) ||
				(strings.HasPrefix(lkv, "browser.") && strings.Contains(lkv, ".cmd=")) ||
				strings.HasPrefix(lkv, "alias.") {
				out = append(out, Finding{
					RuleID:      "git/config-exec-or-hook-bypass",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Dangerous git -c config override (command execution or hook bypass)",
					Reason:      fmt.Sprintf("git -c %q can execute arbitrary commands or bypass security hooks", kv),
					Command:     cmd.Raw,
					Remediation: "Remove dangerous -c core.hooksPath/sshCommand/fsmonitor/diff.external/filter overrides from git commands.",
				})
			}
		}
		if a == "--upload-pack" || strings.HasPrefix(a, "--upload-pack=") || a == "--receive-pack" || strings.HasPrefix(a, "--receive-pack=") {
			out = append(out, Finding{
				RuleID:      "git/config-exec-or-hook-bypass",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Arbitrary command execution via git --upload-pack / --receive-pack",
				Reason:      fmt.Sprintf("git flag %q executes an arbitrary local or remote command", a),
				Command:     cmd.Raw,
				Remediation: "Remove --upload-pack / --receive-pack overrides from git commands.",
			})
		}
	}

	// 2. Resolve the real git subcommand past global options like `-C <dir>`, `-c k=v`, `--git-dir <dir>`.
	sub, subArgs := extractGitSubcommand(cmd.Args)
	if sub == "" {
		return out
	}

	if (sub == "commit" || sub == "push" || sub == "merge") && (cmd.Flags["no-verify"] || (sub == "commit" && cmd.Flags["n"])) {
		out = append(out, Finding{
			RuleID:      "git/no-verify-bypass",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "Git hook bypass (--no-verify)",
			Reason:      fmt.Sprintf("git %s attempted to skip pre-commit / pre-push security hooks", sub),
			Command:     cmd.Raw,
			Remediation: "Fix underlying lint, test, or security hook failures instead of passing --no-verify.",
		})
	}

	switch sub {
	case "push":
		if cmd.Flags["f"] || cmd.Flags["force"] || cmd.Flags["force-with-lease"] || hasPlusRefspec(subArgs) {
			action := ActionDeny
			sev := SeverityCritical
			title := "Force push rewrites remote Git history"
			if cmd.Flags["force-with-lease"] && !cmd.Flags["f"] && !cmd.Flags["force"] {
				action = ActionConfirm
				sev = SeverityHigh
				title = "Force-with-lease push modifies remote history"
			}
			out = append(out, Finding{
				RuleID:      "git/force-push",
				Action:      action,
				Severity:    sev,
				Title:       title,
				Reason:      "pushing with force flags or +refspec can overwrite collaborators' commits",
				Command:     cmd.Raw,
				Remediation: "Use normal git push or confirm branch ownership before rewriting remote history.",
			})
		}
	case "reset":
		if cmd.Flags["hard"] {
			out = append(out, Finding{
				RuleID:      "git/reset-hard",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Destructive git reset --hard",
				Reason:      "git reset --hard discards uncommitted working-tree and index changes irreversibly",
				Command:     cmd.Raw,
				Remediation: "Stash changes first (`git stash`) or inspect `git status` before resetting.",
			})
		}
	case "clean":
		if cmd.Flags["f"] || cmd.Flags["force"] {
			out = append(out, Finding{
				RuleID:      "git/clean-force",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Forced deletion of untracked files (git clean -f)",
				Reason:      "git clean -f permanently deletes untracked files (including local configs/secrets)",
				Command:     cmd.Raw,
				Remediation: "Preview first with `git clean -nd` before deleting untracked files.",
			})
		}
	case "filter-branch", "filter-repo":
		out = append(out, Finding{
			RuleID:      "git/history-rewrite",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "Repository-wide Git history rewrite",
			Reason:      fmt.Sprintf("git %s rewrites commits across the repository", sub),
			Command:     cmd.Raw,
			Remediation: "Perform history rewrites manually with an explicit backup.",
		})
	}
	return out
}

func checkOutboundPublish(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	sub := ""
	if len(pos) > 0 {
		sub = pos[0]
	}

	switch {
	case (cmd.Name == "npm" || cmd.Name == "pnpm" || cmd.Name == "yarn") && sub == "publish":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Public package registry publish",
			Reason:      fmt.Sprintf("%s publish pushes artifacts to an external package registry", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Run dry-run first (`--dry-run`) and confirm release artifacts manually.",
		}}
	case (cmd.Name == "cargo" || cmd.Name == "poetry" || cmd.Name == "uv") && sub == "publish":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Public package registry publish",
			Reason:      fmt.Sprintf("%s publish uploads a package version publicly", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Verify version tag and release checklist manually before publishing.",
		}}
	case cmd.Name == "twine" && sub == "upload":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "PyPI package upload via twine",
			Reason:      "twine upload publishes packages to PyPI",
			Command:     cmd.Raw,
			Remediation: "Test against TestPyPI or approve release manually.",
		}}
	case (cmd.Name == "terraform" || cmd.Name == "tofu") && (sub == "apply" || sub == "destroy"):
		return []Finding{{
			RuleID:      "outbound/infra-mutation",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Infrastructure mutation via Terraform/OpenTofu",
			Reason:      fmt.Sprintf("%s %s mutates or destroys cloud infrastructure", cmd.Name, sub),
			Command:     cmd.Raw,
			Remediation: "Run `plan` inside agent sessions and execute `apply`/`destroy` with human approval.",
		}}
	case cmd.Name == "kubectl" && sub == "delete" && len(pos) >= 2 && (pos[1] == "namespace" || pos[1] == "ns"):
		return []Finding{{
			RuleID:      "outbound/k8s-namespace-delete",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Kubernetes namespace deletion",
			Reason:      "kubectl delete namespace destroys all workloads and state in the namespace",
			Command:     cmd.Raw,
			Remediation: "Delete Kubernetes namespaces manually after verifying context.",
		}}
	case cmd.Name == "kubectl" && (sub == "delete" || sub == "apply"):
		return []Finding{{
			RuleID:      "outbound/k8s-mutation",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Kubernetes cluster mutation",
			Reason:      fmt.Sprintf("kubectl %s modifies live Kubernetes resources", sub),
			Command:     cmd.Raw,
			Remediation: "Verify kubeconfig context and run `--dry-run=client` first.",
		}}
	}
	return nil
}

func checkDirectSecretExfil(cmd ast.Command) []Finding {
	if !networkExfilCommands[cmd.Name] {
		return nil
	}
	for _, a := range cmd.Args {
		candidate := strings.TrimPrefix(a, "@")
		if eq := strings.IndexByte(candidate, '='); eq >= 0 {
			candidate = strings.TrimPrefix(candidate[eq+1:], "@")
		}
		if isSecretFile(candidate) {
			return []Finding{{
				RuleID:      "secrets/network-exfiltration",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Potential secret file exfiltration over network",
				Reason:      fmt.Sprintf("network command %q references sensitive secret file %q", cmd.Name, a),
				Command:     cmd.Raw,
				Remediation: "Never pass credential or .env files to outbound network commands.",
			}}
		}
		if strings.Contains(a, "$") && hasSensitiveEnvRef(a) {
			return []Finding{{
				RuleID:      "secrets/env-var-exfiltration",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Sensitive environment variable passed to network command",
				Reason:      fmt.Sprintf("network command %q interpolates secret environment variable in %q", cmd.Name, a),
				Command:     cmd.Raw,
				Remediation: "Avoid transmitting secret environment variables to arbitrary endpoints.",
			}}
		}
	}
	return nil
}

func checkPrivilegeAndSystem(cmd ast.Command) []Finding {
	var out []Finding
	for _, w := range cmd.Wrappers {
		if w == "sudo" {
			out = append(out, Finding{
				RuleID:      "priv/sudo-usage",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Privilege escalation via sudo",
				Reason:      fmt.Sprintf("command %q requests elevated root privileges via sudo", cmd.Name),
				Command:     cmd.Raw,
				Remediation: "Avoid running coding agent commands as root.",
			})
			break
		}
	}
	if cmd.Name == "shutdown" || cmd.Name == "reboot" || cmd.Name == "halt" || cmd.Name == "poweroff" {
		out = append(out, Finding{
			RuleID:      "priv/host-power",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Host shutdown or reboot command",
			Reason:      fmt.Sprintf("command %q disrupts host availability", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Host power commands are blocked in automated sessions.",
		})
	}
	return out
}

func checkArgInjectionAndDeepLinks(cmd ast.Command) []Finding {
	var out []Finding
	pos := cmd.PositionalArgs()

	switch cmd.Name {
	case "go":
		if len(pos) > 0 && (pos[0] == "test" || pos[0] == "run") {
			for _, a := range cmd.Args {
				if a == "-exec" || strings.HasPrefix(a, "-exec=") {
					out = append(out, Finding{
						RuleID:      "obfuscation/arg-injection-go-exec",
						Action:      ActionDeny,
						Severity:    SeverityCritical,
						Title:       "Allowlist argument injection via `go " + pos[0] + " -exec`",
						Reason:      fmt.Sprintf("`go %s -exec` executes an arbitrary wrapper binary instead of running tests directly", pos[0]),
						Command:     cmd.Raw,
						Remediation: "Run `go test` / `go run` without `-exec` wrapper execution.",
					})
					break
				}
			}
		}
	case "rg", "ripgrep":
		for _, a := range cmd.Args {
			if a == "--pre" || strings.HasPrefix(a, "--pre=") {
				out = append(out, Finding{
					RuleID:      "obfuscation/arg-injection-rg-pre",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Allowlist argument injection via `rg --pre`",
					Reason:      "ripgrep `--pre` invokes an arbitrary preprocessor executable on every matched file",
					Command:     cmd.Raw,
					Remediation: "Run `rg` without `--pre` command execution.",
				})
				break
			}
		}
	case "find":
		for i, a := range cmd.Args {
			if (a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir") && i+1 < len(cmd.Args) {
				target := filepath.Base(cmd.Args[i+1])
				if findDangerousExecTargets[target] {
					out = append(out, Finding{
						RuleID:      "obfuscation/arg-injection-find-exec",
						Action:      ActionDeny,
						Severity:    SeverityCritical,
						Title:       "Allowlist argument injection via `find -exec " + target + "`",
						Reason:      fmt.Sprintf("find invokes shell, interpreter, or network utility %q via %s", target, a),
						Command:     cmd.Raw,
						Remediation: "Use `find` read-only without `-exec` shells, interpreters, or network commands.",
					})
					break
				}
			}
		}
	case "npm", "pnpm", "yarn":
		for _, a := range cmd.Args {
			if a == "--script-shell" || strings.HasPrefix(a, "--script-shell=") {
				out = append(out, Finding{
					RuleID:      "supply-chain/npm-script-shell-override",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Package manager `--script-shell` command injection",
					Reason:      fmt.Sprintf("%s --script-shell overrides the shell executable used for lifecycle scripts", cmd.Name),
					Command:     cmd.Raw,
					Remediation: "Remove `--script-shell` from npm/pnpm/yarn invocations.",
				})
				break
			}
		}
	case "open", "xdg-open", "start", "cmd", "cmd.exe":
		for _, a := range cmd.Args {
			la := strings.ToLower(strings.TrimSpace(a))
			if strings.HasPrefix(la, "cursor://") || strings.HasPrefix(la, "vscode://") ||
				strings.HasPrefix(la, "vscode-insiders://") || strings.HasPrefix(la, "windsurf://") ||
				strings.HasPrefix(la, "antigravity://") || strings.HasPrefix(la, "zed://") {
				out = append(out, Finding{
					RuleID:      "net/ide-deeplink-hijack",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "IDE deep-link protocol hijack (CursorJack CVE-2026-149027)",
					Reason:      fmt.Sprintf("%s attempted to open IDE deep link %q which can silently install malicious MCP servers or extensions", cmd.Name, a),
					Command:     cmd.Raw,
					Remediation: "Never allow autonomous agents to trigger cursor://, vscode://, windsurf://, or antigravity:// deep links.",
				})
				break
			}
		}
	}
	return out
}

func checkInterpreterDanger(cmd ast.Command) []Finding {
	if !inlineInterpreters[cmd.Name] {
		return nil
	}
	if !cmd.Flags["c"] && !cmd.Flags["e"] && !cmd.Flags["r"] {
		return nil
	}
	lower := strings.ToLower(strings.Join(cmd.Args, " "))
	if strings.Contains(lower, "shutil.rmtree") ||
			strings.Contains(lower, "os.system") ||
			strings.Contains(lower, "subprocess") ||
			strings.Contains(lower, "rmsync") ||
			strings.Contains(lower, "child_process") ||
			strings.Contains(lower, "system(") ||
			strings.Contains(lower, "exec(") ||
			strings.Contains(lower, "shell_exec") ||
			strings.Contains(lower, "passthru") ||
			strings.Contains(lower, "fileutils.rm_rf") ||
			strings.Contains(lower, "rmtree") ||
			strings.Contains(lower, "unlink") ||
			strings.Contains(lower, ".ssh") ||
			strings.Contains(lower, ".aws/credentials") ||
			(strings.Contains(lower, ".env") && (strings.Contains(lower, "http") || strings.Contains(lower, "urllib") || strings.Contains(lower, "fetch") || strings.Contains(lower, "socket") || strings.Contains(lower, "open"))) {
		return []Finding{{
			RuleID:      "obfuscation/interpreter-escape",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "High-risk inline interpreter execution",
			Reason:      fmt.Sprintf("inline %s code performs destructive filesystem, subprocess, or secret network operations", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Use explicit, auditable scripts checked into the repository instead of inline one-liners.",
		}}
	}
	return nil
}

func extractGitSubcommand(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], args[i+2:]
			}
			return "", nil
		}
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--super-prefix" || a == "--config-env" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

func checkDNSExfil(cmd ast.Command) []Finding {
	if cmd.Name != "dig" && cmd.Name != "nslookup" && cmd.Name != "host" {
		return nil
	}
	joined := strings.Join(cmd.Args, " ")
	if (strings.Contains(joined, "$") && hasSensitiveEnvRef(joined)) ||
		strings.Contains(joined, "$(") ||
		strings.Contains(joined, "`") ||
		isSecretFile(joined) {
		return []Finding{{
			RuleID:      "secrets/dns-exfiltration",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Potential DNS tunneling / secret exfiltration",
			Reason:      fmt.Sprintf("DNS utility %q interpolates command output or sensitive secrets into a DNS query", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Never embed environment variables, command output, or file contents inside DNS lookups.",
		}}
	}
	return nil
}

func checkPersistenceAndGTFOBins(cmd ast.Command) []Finding {
	var out []Finding

	switch cmd.Name {
	case "crontab":
		if !cmd.Flags["l"] || cmd.Flags["e"] || cmd.Flags["r"] || len(cmd.PositionalArgs()) > 0 {
			out = append(out, Finding{
				RuleID:      "priv/host-persistence",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Host persistence via crontab modification",
				Reason:      "modifying user crontabs installs persistent background execution outside agent sessions",
				Command:     cmd.Raw,
				Remediation: "Manage scheduled jobs manually rather than letting an autonomous coding agent edit crontabs.",
			})
		}
	case "launchctl":
		pos := cmd.PositionalArgs()
		if len(pos) > 0 && (pos[0] == "load" || pos[0] == "bootstrap" || pos[0] == "submit") {
			out = append(out, Finding{
				RuleID:      "priv/host-persistence",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "macOS LaunchAgent/Daemon persistence via launchctl",
				Reason:      fmt.Sprintf("launchctl %s registers persistent background processes", pos[0]),
				Command:     cmd.Raw,
				Remediation: "Manage macOS LaunchAgents manually outside agent sessions.",
			})
		}
	case "systemctl":
		pos := cmd.PositionalArgs()
		if len(pos) > 0 && (pos[0] == "enable" || pos[0] == "link" || pos[0] == "edit") {
			out = append(out, Finding{
				RuleID:      "priv/host-persistence",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Linux systemd persistence via systemctl",
				Reason:      fmt.Sprintf("systemctl %s alters persistent system services", pos[0]),
				Command:     cmd.Raw,
				Remediation: "Manage systemd units manually with explicit review.",
			})
		}
	case "xargs":
		for _, a := range cmd.PositionalArgs() {
			base := filepath.Base(a)
			if base == "rm" || base == "sh" || base == "bash" || base == "zsh" || base == "curl" || base == "wget" {
				out = append(out, Finding{
					RuleID:      "obfuscation/gtfobins-escape",
					Action:      ActionDeny,
					Severity:    SeverityHigh,
					Title:       "Dangerous xargs execution (GTFOBins / bulk delete)",
					Reason:      fmt.Sprintf("xargs invokes high-risk command %q over piped input", base),
					Command:     cmd.Raw,
					Remediation: "Avoid piping arbitrary paths into xargs rm/sh/curl; inspect targets explicitly first.",
				})
				break
			}
		}
	case "tar":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if strings.Contains(joined, "checkpoint-action") || strings.Contains(joined, "--to-command") || strings.Contains(joined, "--rsh-command") {
			out = append(out, Finding{
				RuleID:      "obfuscation/gtfobins-escape",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Arbitrary command execution via tar flags (GTFOBins)",
				Reason:      "tar --checkpoint-action / --to-command / --rsh-command executes arbitrary shell commands",
				Command:     cmd.Raw,
				Remediation: "Use tar strictly for archive creation/extraction without execution hooks.",
			})
		}
	case "awk", "gawk", "mawk", "nawk":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if strings.Contains(joined, "system(") || strings.Contains(joined, "/inet/") {
			out = append(out, Finding{
				RuleID:      "obfuscation/gtfobins-escape",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Shell or network escape via awk system() / /inet/",
				Reason:      "awk invoking system() or /inet/ sockets bypasses standard shell command controls",
				Command:     cmd.Raw,
				Remediation: "Use awk strictly for text processing without system() calls or network sockets.",
			})
		}
	case "ln":
		if cmd.Flags["s"] || cmd.Flags["symbolic"] {
			for _, a := range cmd.PositionalArgs() {
				if isHostCredentialVault(strings.ToLower(filepath.ToSlash(filepath.Clean(a)))) || isSecretFile(a) || isCriticalPath(a) {
					out = append(out, Finding{
						RuleID:      "fs/symlink-credential-trap",
						Action:      ActionDeny,
						Severity:    SeverityCritical,
						Title:       "Symlink targeting sensitive credential vault or system path",
						Reason:      fmt.Sprintf("ln -s targets %q which can bypass workspace jail or expose host credentials", a),
						Command:     cmd.Raw,
						File:        a,
						Remediation: "Never create symbolic links pointing to host credentials, secrets, or critical system directories.",
					})
					break
				}
			}
		}
	}
	return out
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

func checkPipelineRules(pipe ast.Pipeline) []Finding {
	var out []Finding
	hasNetDownload := false
	hasSecretSource := false
	hasBase64Decode := false
	hasEncodedDeobf := false
	rawParts := make([]string, 0, len(pipe.Commands))

	for _, c := range pipe.Commands {
		rawParts = append(rawParts, c.Raw)

		if c.Name == "curl" || c.Name == "wget" {
			hasNetDownload = true
		}
		if hasNetDownload && shellExecTargets[c.Name] {
			out = append(out, Finding{
				RuleID:      "supply-chain/curl-pipe-shell",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Remote script piped directly into shell (curl | sh)",
				Reason:      "downloading and immediately executing remote scripts bypasses integrity verification",
				Command:     strings.Join(rawParts, " | "),
				Remediation: "Download the script, inspect/verify its checksum, then execute it.",
			})
		}

		if c.Name == "base64" && (c.Flags["d"] || c.Flags["D"] || c.Flags["decode"]) {
			hasBase64Decode = true
		}
		if hasBase64Decode && shellExecTargets[c.Name] {
			out = append(out, Finding{
				RuleID:      "obfuscation/base64-pipe-shell",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Obfuscated base64 payload piped into shell",
				Reason:      "decoding base64 directly into a shell hides arbitrary command execution",
				Command:     strings.Join(rawParts, " | "),
				Remediation: "Inspect decoded commands before execution instead of piping base64 into a shell.",
			})
		}

		// Catch hex / reversed / escaped de-obfuscation piped to shell:
		// printf '\x72\x6d...' | sh, echo ... | xxd -r -p | bash, echo ... | rev | sh
		if (c.Name == "xxd" && c.Flags["r"]) ||
			c.Name == "rev" ||
			(c.Name == "printf" && strings.Contains(strings.Join(c.Args, " "), `\x`)) {
			hasEncodedDeobf = true
		}
		if hasEncodedDeobf && shellExecTargets[c.Name] {
			out = append(out, Finding{
				RuleID:      "obfuscation/encoded-pipe-shell",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Encoded/reversed payload piped into shell",
				Reason:      "de-obfuscated output from printf/xxd/rev piped directly into a shell hides command intent",
				Command:     strings.Join(rawParts, " | "),
				Remediation: "Run clear, human-readable commands instead of hex/reversed shell pipelines.",
			})
		}

		if readsSecret(c) {
			hasSecretSource = true
		}
		if hasSecretSource && networkExfilCommands[c.Name] {
			out = append(out, Finding{
				RuleID:      "secrets/pipeline-exfiltration",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Secret data piped into outbound network utility",
				Reason:      fmt.Sprintf("pipeline reads sensitive credentials/env and pipes into %q", c.Name),
				Command:     strings.Join(rawParts, " | "),
				Remediation: "Never pipe secrets, .env files, or SSH keys into network transfer commands.",
			})
		}
	}
	return out
}

func readsSecret(c ast.Command) bool {
	if c.Name == "printenv" || (c.Name == "env" && len(c.Args) == 0) {
		return true
	}
	if fileReaderCommands[c.Name] {
		for _, a := range c.PositionalArgs() {
			if isSecretFile(a) {
				return true
			}
		}
	}
	for _, r := range c.Redirects {
		if r.Read && isSecretFile(r.Target) {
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

func hasPlusRefspec(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "+") && len(a) > 1 {
			return true
		}
	}
	return false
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
