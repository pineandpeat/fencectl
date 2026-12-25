package policy

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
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
