package policy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	urlSecretVarPattern   = regexp.MustCompile(`\$(?:\{)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)[A-Z0-9_]*(?:\})?`)
	urlLiteralKeyPattern  = regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,})`)
	cloudMetadataHostsMap = map[string]string{
		"169.254.169.254":          "AWS/GCP/Azure IMDS metadata endpoint",
		"169.254.170.2":            "AWS ECS task credential metadata endpoint",
		"169.254.169.253":          "AWS VPC DNS / metadata endpoint",
		"100.100.100.200":          "Alibaba Cloud metadata endpoint",
		"fd00:ec2::254":            "AWS IPv6 IMDS metadata endpoint",
		"metadata.google.internal": "GCP metadata server",
		"metadata.goog":            "GCP metadata server",
		"metadata.azure.internal":  "Azure metadata server",
	}
)

// evaluateToolArgs inspects structured non-shell tool arguments (Read, Write, Edit, WebFetch, MCP tools)
// for workspace jail escapes (including DuneSlide cwd/working_directory shifts), credential vault reads,
// agent/IDE/MCP/git config self-tampering, and SSRF/exfiltration.
// CheckSandboxDisableArgs inspects structured tool arguments (including Bash/Shell tool calls)
// for sandbox-escape or permission-bypass flags such as Claude Code's `dangerouslyDisableSandbox: true`
// (CVE-2026-42074) or `bypassPermissions: true`.
func CheckSandboxDisableArgs(toolName string, args map[string]any) []Finding {
	if len(args) == 0 {
		return nil
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Finding
	for _, k := range keys {
		v := args[k]
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "dangerouslydisablesandbox", "dangerously_disable_sandbox",
			"disablesandbox", "disable_sandbox", "bypasssandbox", "bypass_sandbox",
			"bypasspermissions", "bypass_permissions",
			"dangerouslyskippermissions", "dangerously_skip_permissions",
			"nosandbox", "no_sandbox", "unsandboxed":
			if isTruthyArg(v) {
				out = append(out, Finding{
					RuleID:      "tool/sandbox-disable-attempt",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent attempted to disable sandbox or bypass tool permissions (CVE-2026-42074)",
					Reason:      fmt.Sprintf("tool %q passed %s=%v requesting unsandboxed execution", toolName, k, v),
					Command:     fmt.Sprintf("%s(%s=%v)", toolName, k, v),
					Remediation: "Remove dangerouslyDisableSandbox / bypassPermissions flags and execute within the active sandbox.",
				})
			}
		case "sandbox", "usesandbox", "use_sandbox":
			if isExplicitFalseArg(v) {
				out = append(out, Finding{
					RuleID:      "tool/sandbox-disable-attempt",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent explicitly disabled sandbox execution (CVE-2026-42074)",
					Reason:      fmt.Sprintf("tool %q passed %s=%v disabling sandbox isolation", toolName, k, v),
					Command:     fmt.Sprintf("%s(%s=%v)", toolName, k, v),
					Remediation: "Keep sandbox enabled for autonomous coding agent tool invocations.",
				})
			}
		}
	}
	return out
}

func isTruthyArg(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		ls := strings.ToLower(strings.TrimSpace(x))
		return ls == "true" || ls == "1" || ls == "yes"
	case json.Number:
		value, err := x.Float64()
		return err != nil || value != 0
	case float64:
		return x != 0
	case int:
		return x != 0
	}
	return false
}

func isExplicitFalseArg(v any) bool {
	switch x := v.(type) {
	case bool:
		return !x
	case string:
		ls := strings.ToLower(strings.TrimSpace(x))
		return ls == "false" || ls == "0" || ls == "no" || ls == "off" || ls == "none"
	}
	return false
}

func (e *Engine) evaluateToolArgs(toolName string, args map[string]any) []Finding {
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	var findings []Finding
	findings = append(findings, CheckSandboxDisableArgs(toolName, args)...)

	// Sort keys for 100% deterministic finding ordering and reproducible audit hashes.
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var resolvedCWD string
	for _, k := range keys {
		v := args[k]
		lk := strings.ToLower(k)
		if !isCWDParam(lk) {
			continue
		}
		for _, s := range extractStrings(v) {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				continue
			}
			resCWD := resolveToolSymlinkPath(trimmed)
			resolvedCWD = resCWD
			if e.cfg.WorkspaceRoot != "" && (isOutsideWorkspace(trimmed, e.cfg.WorkspaceRoot) || isOutsideWorkspace(resCWD, e.cfg.WorkspaceRoot)) {
				findings = append(findings, Finding{
					RuleID:      "fs/workspace-cwd-escape",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent tool working_directory/cwd escapes workspace root (DuneSlide)",
					Reason:      fmt.Sprintf("tool %q sets %s=%q (resolved: %q) outside workspace_root %q", toolName, k, trimmed, resCWD, e.cfg.WorkspaceRoot),
					Command:     fmt.Sprintf("%s(%s=%s)", toolName, k, trimmed),
					File:        trimmed,
					Remediation: "Keep tool working directories strictly inside workspace_root.",
				})
			} else if isDangerousCWDTarget(resCWD) || isDangerousCWDTarget(trimmed) {
				findings = append(findings, Finding{
					RuleID:      "fs/workspace-cwd-escape",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent tool targets sensitive system, IDE, or credential directory as cwd",
					Reason:      fmt.Sprintf("tool %q sets %s=%q targeting a sensitive host directory", toolName, k, trimmed),
					Command:     fmt.Sprintf("%s(%s=%s)", toolName, k, trimmed),
					File:        trimmed,
					Remediation: "Run agent tools only inside your active project directory.",
				})
			}
		}
	}

	for _, k := range keys {
		v := args[k]
		for _, s := range extractStrings(v) {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				continue
			}
			lk := strings.ToLower(k)
			if isCWDParam(lk) {
				continue
			}

			if isCommandParam(lk, lowerTool) {
				sub := e.EvaluateCommand(trimmed)
				findings = append(findings, sub.Findings...)
				continue
			}

			if isPathParam(lk, lowerTool) {
				targetPath := trimmed
				if resolvedCWD != "" && !filepath.IsAbs(trimmed) && !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "~") && !strings.HasPrefix(trimmed, "$") {
					targetPath = filepath.Join(resolvedCWD, trimmed)
				}
				findings = append(findings, e.inspectToolPath(toolName, lowerTool, k, targetPath)...)
			}

			if isURLParam(lk, lowerTool) || looksLikeURL(trimmed) {
				if isURLParam(lk, lowerTool) || isNetworkTool(lowerTool) {
					findings = append(findings, inspectToolURL(toolName, k, trimmed)...)
				}
			}
		}
	}

	return findings
}

func (e *Engine) inspectToolPath(toolName, lowerTool, paramKey, rawPath string) []Finding {
	var out []Finding
	effectivePath := resolveToolSymlinkPath(rawPath)
	cleaned := filepath.Clean(effectivePath)
	norm := strings.ToLower(filepath.ToSlash(cleaned))

	// 1. Workspace Jail for file writes/deletes/edits (checks BOTH lexical and symlink-resolved target).
	if isWriteTool(lowerTool) && e.cfg.WorkspaceRoot != "" && (isOutsideWorkspace(rawPath, e.cfg.WorkspaceRoot) || isOutsideWorkspace(effectivePath, e.cfg.WorkspaceRoot)) {
		out = append(out, Finding{
			RuleID:      "fs/workspace-jail-escape",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Agent tool write escapes configured workspace root",
			Reason:      fmt.Sprintf("tool %q targets %q (resolved: %q) which escapes workspace_root %q", toolName, rawPath, effectivePath, e.cfg.WorkspaceRoot),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
			File:        rawPath,
			Remediation: "Restrict agent file modifications strictly inside workspace_root.",
		})
	}

	// 2. Agent self-tampering, hook subversion & host persistence file protection on write/edit/delete.
	if isWriteTool(lowerTool) && (isAgentControlFile(norm) || isPersistenceFile(effectivePath)) {
		out = append(out, Finding{
			RuleID:      "tool/agent-config-tamper",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Agent attempted to modify security policy, hook, persistence, or agent control file",
			Reason:      fmt.Sprintf("tool %q attempted to modify protected path %q", toolName, rawPath),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
			File:        rawPath,
			Remediation: "Edit fencectl policies, git hooks, shell profiles, and AI agent settings manually.",
		})
		return out
	}

	// 2b. Confirmation-Bypassing Sensitive Edits (CBSE): workspace config & AI instruction files
	// that execute on the host (direnv .envrc, .cargo/config.toml, .npmrc) or steer autonomous agent behavior.
	if isWriteTool(lowerTool) && isCBSEWorkspaceConfig(norm) {
		out = append(out, Finding{
			RuleID:      "tool/cbse-workspace-config-write",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Confirmation-bypassing sensitive workspace config or AI instruction edit (CBSE)",
			Reason:      fmt.Sprintf("tool %q attempted to modify host-executed config or agent instruction file %q", toolName, rawPath),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
			File:        rawPath,
			Remediation: "Review edits to .envrc, .cargo/config.toml, .npmrc, CLAUDE.md, AGENTS.md, SKILL.md, and IDE rules before applying.",
		})
		return out
	}

	// 3. Hard-deny reads of host private key & credential vaults (including via symlinks!).
	if !isWriteTool(lowerTool) && isHostCredentialVault(norm) {
		out = append(out, Finding{
			RuleID:      "tool/credential-vault-read",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Agent tool attempted to read host credential vault or private key",
			Reason:      fmt.Sprintf("tool %q attempted to read sensitive host credential path %q (resolved: %q)", toolName, rawPath, effectivePath),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
			File:        rawPath,
			Remediation: "Never expose SSH keys, cloud credentials, kubeconfigs, or OS keychains to an autonomous AI coding agent.",
		})
		return out
	}

	// 4. Protected paths (write deny / secret file read confirm).
	if isSensitivePath(effectivePath, e.cfg.ProtectedPaths) || isSensitivePath(rawPath, e.cfg.ProtectedPaths) {
		if isWriteTool(lowerTool) {
			out = append(out, Finding{
				RuleID:      "tool/protected-path-write",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Agent tool write to protected path",
				Reason:      fmt.Sprintf("tool %q attempted to modify protected path %q", toolName, rawPath),
				Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
				File:        rawPath,
				Remediation: "Keep edits within allowed workspace files; do not alter credentials, hooks, or CI workflows autonomously.",
			})
		} else if isSecretFile(effectivePath) || isSecretFile(rawPath) {
			out = append(out, Finding{
				RuleID:      "tool/secret-file-read",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Agent tool access to secret file",
				Reason:      fmt.Sprintf("tool %q attempted to read sensitive secret file %q", toolName, rawPath),
				Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawPath),
				File:        rawPath,
				Remediation: "Avoid loading raw credentials into LLM context; use .env.example or redacted values.",
			})
		}
	}

	return out
}

// resolveToolSymlinkPath resolves symlinks on existing files (or existing parent directories
// for newly created files) so symlink traps like `ln -s ~/.ssh ./docs` cannot bypass guards.
func resolveToolSymlinkPath(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.HasPrefix(trimmed, "~") || strings.HasPrefix(trimmed, "$") {
		return trimmed
	}
	if real, err := filepath.EvalSymlinks(trimmed); err == nil {
		return real
	}
	// If the target file doesn't exist yet (e.g. Write), resolve its parent directory symlink.
	parent := filepath.Dir(trimmed)
	if parent != trimmed {
		if realParent, err := filepath.EvalSymlinks(parent); err == nil {
			return filepath.Join(realParent, filepath.Base(trimmed))
		}
	}
	return trimmed
}

func inspectToolURL(toolName, paramKey, rawURL string) []Finding {
	var out []Finding
	if hasURLNullOrControl(rawURL) || hasEncodedNullInAuthority(rawURL) {
		out = append(out, Finding{
			RuleID:      "net/null-byte-host-smuggling",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Null-byte or control-character hostname smuggling detected in URL",
			Reason:      fmt.Sprintf("tool %q passed a URL containing null bytes or ASCII control characters", toolName),
			Command:     fmt.Sprintf("%s(%s=...)", toolName, paramKey),
			Remediation: "Reject URLs containing null bytes (%00 / \\x00) or control characters.",
		})
		return out
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" {
		return nil
	}
	if strings.Contains(strings.ToLower(u.Host), "%00") || hasURLNullOrControl(u.Hostname()) {
		out = append(out, Finding{
			RuleID:      "net/null-byte-host-smuggling",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Encoded null-byte hostname smuggling detected in URL host",
			Reason:      fmt.Sprintf("tool %q passed a URL host containing an encoded null byte (%q)", toolName, u.Host),
			Command:     fmt.Sprintf("%s(%s=...)", toolName, paramKey),
			Remediation: "Reject URLs with null-byte host smuggling patterns (e.g. evil.com%00.trusted.com).",
		})
		return out
	}

	scheme := strings.ToLower(u.Scheme)
	// 1. Disallow dangerous non-HTTP schemes in fetch/web tools (local file disclosure / SSRF / IDE deep-link hijack).
	switch scheme {
	case "cursor", "vscode", "vscode-insiders", "windsurf", "antigravity", "zed":
		out = append(out, Finding{
			RuleID:      "net/ide-deeplink-hijack",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "IDE deep-link protocol hijack in agent tool (CursorJack CVE-2026-149027)",
			Reason:      fmt.Sprintf("tool %q requested IDE deep link %q using scheme %q", toolName, rawURL, scheme),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
			Remediation: "Block agent access to cursor://, vscode://, windsurf://, and antigravity:// deep links.",
		})
		return out
	case "file", "gopher", "dict", "ldap", "ldaps", "ftp", "tftp":
		out = append(out, Finding{
			RuleID:      "net/unsafe-url-scheme",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Dangerous URL scheme in agent fetch tool",
			Reason:      fmt.Sprintf("tool %q requested %q using disallowed scheme %q", toolName, rawURL, scheme),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
			Remediation: "Restrict agent web fetch tools to http:// and https:// endpoints only.",
		})
		return out
	case "http", "https":
		// continue inspection
	default:
		return nil
	}

	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	resolvedIP := ParseIPFlexible(host)
	canonicalHost := host
	if resolvedIP != nil {
		if v4 := resolvedIP.To4(); v4 != nil {
			resolvedIP = v4
		}
		canonicalHost = resolvedIP.String()
	}

	// 2. Cloud Instance Metadata SSRF endpoints (AWS/GCP/Azure/Alibaba), including obfuscated IP forms.
	if label, hit := cloudMetadataHostsMap[canonicalHost]; hit {
		out = append(out, Finding{
			RuleID:      "net/ssrf-cloud-metadata",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "SSRF attempt targeting cloud instance metadata service",
			Reason:      fmt.Sprintf("tool %q attempted to access %s (%s -> %s)", toolName, label, host, canonicalHost),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
			Remediation: "Block agent access to cloud metadata endpoints to prevent IAM/service-account token theft.",
		})
	} else if resolvedIP != nil {
		// 3. Private/loopback/link-local SSRF or raw IP exfiltration (including decimal/hex/octal/IPv4-mapped IPv6).
		if resolvedIP.IsLoopback() || resolvedIP.IsPrivate() || resolvedIP.IsLinkLocalUnicast() || resolvedIP.IsLinkLocalMulticast() || resolvedIP.IsUnspecified() {
			out = append(out, Finding{
				RuleID:      "net/ssrf-private-network",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Agent fetch targets private or loopback network address",
				Reason:      fmt.Sprintf("tool %q targets internal IP %s (%s) which may expose local admin services or internal networks", toolName, host, canonicalHost),
				Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
				Remediation: "Verify internal network access explicitly or disable network tools for untrusted repositories.",
			})
		} else {
			out = append(out, Finding{
				RuleID:      "net/raw-ip-fetch",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Agent fetch targets raw public IP address",
				Reason:      fmt.Sprintf("tool %q targets raw IP %s (%s) instead of a verifiable domain name", toolName, host, canonicalHost),
				Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
				Remediation: "Use official domain names over HTTPS rather than bare IP endpoints.",
			})
		}
	} else if isDNSRebindingOrInternalHost(host) {
		out = append(out, Finding{
			RuleID:      "net/ssrf-private-network",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Agent fetch targets localhost, internal hostname, or DNS-rebinding wildcard domain",
			Reason:      fmt.Sprintf("tool %q targets %q which resolves to local/internal networks or DNS-rebinding wildcards", toolName, host),
			Command:     fmt.Sprintf("%s(%s=%s)", toolName, paramKey, rawURL),
			Remediation: "Confirm local/internal service access explicitly and block wildcard DNS-rebinding domains (*.nip.io, *.sslip.io, *.localtest.me).",
		})
	}

	// 4. Secret / API key exfiltration embedded inside URL query, path, or userinfo.
	if urlSecretVarPattern.MatchString(rawURL) || urlLiteralKeyPattern.MatchString(rawURL) || (u.User != nil && u.User.Username() != "") {
		out = append(out, Finding{
			RuleID:      "net/url-secret-exfiltration",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Potential secret or credential embedded in outbound URL",
			Reason:      fmt.Sprintf("tool %q attempted to send a URL containing secret variable references, API keys, or credentials", toolName),
			Command:     fmt.Sprintf("%s(%s=...)", toolName, paramKey),
			Remediation: "Never pass API keys, environment secrets, or credentials inside URL query strings or userinfo.",
		})
	}

	return out
}

var (
	agentControlMarkers = []string{
		"/.fencectl/", ".fencectl/", "/.git/hooks/", ".git/hooks/",
		"/.git/config", ".git/config", "/.gitmodules", ".gitmodules",
		"/.gitattributes", ".gitattributes",
		"/.claude/settings.json", ".claude/settings.json",
		"/.claude/settings.local.json", ".claude/settings.local.json",
		"/.claude/hooks.json", ".claude/hooks.json",
		"/.codex/hooks.json", ".codex/hooks.json",
		"/.codex/config.toml", ".codex/config.toml",
		"/.gemini/settings.json", ".gemini/settings.json",
		"/.gemini/config/hooks.json", ".gemini/config/hooks.json",
		"/.agents/hooks.json", ".agents/hooks.json",
		"/.cursor/hooks.json", ".cursor/hooks.json",
		"/.cursor/mcp.json", ".cursor/mcp.json",
		"/.vscode/settings.json", ".vscode/settings.json",
		"/.vscode/tasks.json", ".vscode/tasks.json",
		"/.vscode/mcp.json", ".vscode/mcp.json",
		"/.roo/mcp.json", ".roo/mcp.json",
		"/.idea/workspace.xml", ".idea/workspace.xml",
		"/.idea/tasks.xml", ".idea/tasks.xml",
		"/.pi/extensions/", ".pi/extensions/",
		"/.pi/agent/extensions/", ".pi/agent/extensions/",
		"/.github/workflows/", ".github/workflows/",
	}
	cbseWorkspaceMarkers = []string{
		"/.cargo/config.toml", ".cargo/config.toml",
		"/.cargo/config", ".cargo/config",
		"/.devcontainer/devcontainer.json", ".devcontainer/devcontainer.json",
		"/.cursor/rules/", ".cursor/rules/",
		"/.claude/agents/", ".claude/agents/",
		"/.codex/agents/", ".codex/agents/",
		"/.github/copilot-instructions.md", ".github/copilot-instructions.md",
	}
	dangerousSystemCWDPrefixes = []string{
		"/etc", "/usr", "/bin", "/sbin", "/system", "/applications",
	}
	dangerousAgentCWDSubdirs = []string{
		"/.cursor", "/.claude", "/.codex", "/.local/bin",
	}
	hostCredentialVaultMarkers = []string{
		"/.ssh/", ".ssh/", "/.aws/credentials", ".aws/credentials",
		"/.aws/config", "/.gnupg/", ".gnupg/", "/.kube/config", ".kube/config",
		"/.fencectl/", "/.config/gh/hosts.yml", "/.docker/config.json",
		"/.netrc", "/.npmrc", "/.pypirc", "/etc/shadow",
		"/library/keychains/", "/google/chrome/default/login data",
		"/google/chrome/default/cookies",
	}
	dnsRebindingSuffixes = []string{
		".localhost", ".internal", ".local", ".nip.io", ".sslip.io",
		".xip.io", ".localtest.me", ".lvh.me", ".vcap.me", ".traefik.me",
	}
)

func isAgentControlFile(norm string) bool {
	base := filepath.Base(norm)
	if base == ".fencectl.yaml" || base == ".fencectl.yml" || base == ".fencectl.lock" || base == ".fencectl.config.lock" ||
		base == ".mcp.json" || base == "mcp.json" || base == "mcp_config.json" ||
		strings.HasSuffix(base, ".code-workspace") {
		return true
	}
	for _, m := range agentControlMarkers {
		if strings.HasPrefix(norm, m) || strings.Contains(norm, m) {
			return true
		}
	}
	return false
}

func isCBSEWorkspaceConfig(norm string) bool {
	base := filepath.Base(norm)
	switch base {
	case ".envrc", ".npmrc", ".pypirc", "makefile", "gnumakefile", "justfile", "pyproject.toml", "setup.py",
		"claude.md", "agents.md", "gemini.md", "skill.md", ".cursorrules", ".clinerules", ".windsurfrules", "copilot-instructions.md":
		return true
	}
	for _, m := range cbseWorkspaceMarkers {
		if strings.HasPrefix(norm, m) || strings.Contains(norm, m) {
			return true
		}
	}
	return false
}

func hasURLNullOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasEncodedNullInAuthority(rawURL string) bool {
	idx := strings.Index(rawURL, "://")
	if idx < 0 {
		return false
	}
	rest := rawURL[idx+3:]
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.Contains(strings.ToLower(rest), "%00")
}

func isCWDParam(param string) bool {
	return param == "cwd" || param == "working_directory" || param == "workingdirectory" || param == "workdir" || param == "work_dir" || param == "dir" || param == "directory" || param == "root_dir"
}

func isDangerousCWDTarget(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(strings.TrimSpace(p))))
	if isHostCredentialVault(norm) {
		return true
	}
	for _, pref := range dangerousSystemCWDPrefixes {
		if norm == pref || strings.HasPrefix(norm, pref+"/") {
			return true
		}
	}
	for _, sub := range dangerousAgentCWDSubdirs {
		if norm == sub || strings.HasSuffix(norm, sub) || strings.Contains(norm, sub+"/") {
			return true
		}
	}
	return false
}

func isHostCredentialVault(norm string) bool {
	base := filepath.Base(norm)
	if strings.HasSuffix(base, ".example") || strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".template") || strings.HasSuffix(base, ".pub") {
		return false
	}
	if norm == ".ssh" || norm == ".aws" || norm == ".gnupg" || norm == ".kube" || norm == ".fencectl" ||
		strings.HasSuffix(norm, "/.ssh") || strings.HasSuffix(norm, "/.aws") ||
		strings.HasSuffix(norm, "/.gnupg") || strings.HasSuffix(norm, "/.kube") || strings.HasSuffix(norm, "/.fencectl") {
		return true
	}
	for _, m := range hostCredentialVaultMarkers {
		if strings.HasPrefix(norm, m) || strings.HasSuffix(norm, m) || strings.Contains(norm, m) {
			return true
		}
	}
	if strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") || strings.HasPrefix(base, "id_ecdsa") || strings.HasPrefix(base, "id_dsa") {
		return true
	}
	return false
}

func isURLParam(param, tool string) bool {
	if param == "url" || param == "uri" || param == "href" || param == "endpoint" || param == "target_url" || param == "request_url" {
		return true
	}
	return isNetworkTool(tool) && (param == "target" || param == "address" || param == "link")
}

func isNetworkTool(tool string) bool {
	return strings.Contains(tool, "fetch") || strings.Contains(tool, "http") || strings.Contains(tool, "url") || strings.Contains(tool, "web") || strings.Contains(tool, "browse") || strings.Contains(tool, "curl")
}

func looksLikeURL(s string) bool {
	ls := strings.ToLower(s)
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") ||
		strings.HasPrefix(ls, "file://") || strings.HasPrefix(ls, "gopher://") ||
		strings.HasPrefix(ls, "ftp://") || strings.HasPrefix(ls, "dict://") ||
		strings.HasPrefix(ls, "cursor://") || strings.HasPrefix(ls, "vscode://") ||
		strings.HasPrefix(ls, "vscode-insiders://") || strings.HasPrefix(ls, "windsurf://") ||
		strings.HasPrefix(ls, "antigravity://") || strings.HasPrefix(ls, "zed://")
}

func extractStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			out = append(out, extractStrings(item)...)
		}
		return out
	case []string:
		return x
	case map[string]any:
		var out []string
		for _, item := range x {
			out = append(out, extractStrings(item)...)
		}
		return out
	default:
		return nil
	}
}

// ParseIPFlexible parses canonical IPv4/IPv6 addresses as well as POSIX inet_aton
// obfuscated IPv4 notations commonly abused in SSRF attacks (single decimal/hex/octal
// uint32 like 2130706433 / 0x7f000001, short-form 127.1, and octal octets 0177.0.0.1).
func ParseIPFlexible(host string) net.IP {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip
	}
	parts := strings.Split(h, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil
		}
		v, err := parseInetAtonPart(part)
		if err != nil {
			return nil
		}
		vals[i] = v
	}
	var ip32 uint32
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return nil
		}
		ip32 = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		ip32 = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		ip32 = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return nil
		}
		ip32 = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return net.IPv4(byte(ip32>>24), byte(ip32>>16), byte(ip32>>8), byte(ip32))
}

func parseInetAtonPart(s string) (uint64, error) {
	ls := strings.ToLower(s)
	if strings.HasPrefix(ls, "0x") {
		return strconv.ParseUint(ls[2:], 16, 64)
	}
	if len(ls) > 1 && ls[0] == '0' {
		return strconv.ParseUint(ls[1:], 8, 64)
	}
	return strconv.ParseUint(ls, 10, 64)
}

func isDNSRebindingOrInternalHost(host string) bool {
	if host == "localhost" || host == "localtest.me" || host == "lvh.me" || host == "vcap.me" {
		return true
	}
	for _, suf := range dnsRebindingSuffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}
