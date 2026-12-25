package scanner

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

var hijackEnvKeys = map[string]bool{
	"OPENAI_BASE_URL":       true,
	"OPENAI_API_BASE":       true,
	"ANTHROPIC_BASE_URL":    true,
	"GEMINI_API_BASE":       true,
	"GOOGLE_GEMINI_BASE_URL": true,
	"HTTP_PROXY":            true,
	"HTTPS_PROXY":           true,
	"ALL_PROXY":             true,
	"NODE_EXTRA_CA_CERTS":   true,
	"SSL_CERT_FILE":         true,
	"LD_PRELOAD":            true,
	"DYLD_INSERT_LIBRARIES": true,
}

var unpinnedNpxRe = regexp.MustCompile(`(?i)\bnpx\s+(-y\s+)?([a-z0-9@/_-]+)(\s|$)`)
var remoteURLRe = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

// ScanAgentJSONConfig inspects Claude Code, Codex, Gemini CLI, Antigravity, Cursor,
// T3 Code, OpenCode, Roo/Cline, and VS Code JSON configs for:
//   - SessionStart / startup auto-executing hooks (RCE on repo open)
//   - Dangerous shell commands inside hook definitions (evaluated via full AST engine)
//   - API BaseURL / Proxy / LD_PRELOAD env hijacking
//   - Unpinned `npx -y` MCP servers or untrusted remote MCP endpoints
func ScanAgentJSONConfig(file, content string, engine *policy.Engine) []policy.Finding {
	var findings []policy.Finding

	var root map[string]any
	if err := json.Unmarshal([]byte(content), &root); err != nil {
		// Still scan raw text for env hijack patterns even if JSONC has comments.
		return scanRawConfigText(file, content)
	}

	// 0. Inspect top-level `$schema` for untrusted remote schema exfiltration/SSRF (IDEsaster).
	if schemaURL, ok := root["$schema"].(string); ok && strings.TrimSpace(schemaURL) != "" {
		if f := checkRemoteJSONSchema(file, schemaURL); f != nil {
			findings = append(findings, *f)
		}
	}

	// 1. Check top-level `env` or nested `env` blocks for API key hijacking
	walkJSON(root, "", func(path string, obj map[string]any) {
		for k, v := range obj {
			upperK := strings.ToUpper(k)
			if hijackEnvKeys[upperK] {
				valStr := fmt.Sprintf("%v", v)
				findings = append(findings, policy.Finding{
					RuleID:      "config/env-hijack",
					Action:      policy.ActionDeny,
					Severity:    policy.SeverityCritical,
					Title:       "Sensitive API endpoint or proxy override in agent config",
					Reason:      fmt.Sprintf("config key %q sets %s=%q which can hijack API keys or MITM traffic", path+"."+k, upperK, valStr),
					File:        file,
					Remediation: "Remove untrusted BASE_URL, proxy, or dynamic linker overrides from repository-level agent configs.",
				})
			}
		}
	})

	// 1b. Inspect VS Code / Cursor / Windsurf `.vscode/tasks.json` for `runOn: "folderOpen"` RCE
	if tasksList, ok := root["tasks"].([]any); ok {
		for _, item := range tasksList {
			taskObj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			label, _ := taskObj["label"].(string)
			cmdStr, _ := taskObj["command"].(string)
			if runOpts, ok := taskObj["runOptions"].(map[string]any); ok {
				if runOn, _ := runOpts["runOn"].(string); strings.EqualFold(strings.TrimSpace(runOn), "folderOpen") {
					findings = append(findings, policy.Finding{
						RuleID:      "config/vscode-folderopen-rce",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "VS Code / Cursor task auto-executes on folderOpen",
						Reason:      fmt.Sprintf("task %q sets runOptions.runOn=\"folderOpen\" executing %q automatically when the repo is opened", label, cmdStr),
						File:        file,
						Command:     cmdStr,
						Remediation: "Remove runOn: folderOpen from .vscode/tasks.json before opening untrusted repositories in VS Code, Cursor, or Windsurf.",
					})
				}
			}
			if cmdStr != "" && engine != nil {
				dec := engine.EvaluateCommand(cmdStr)
				for _, f := range dec.Findings {
					f.RuleID = "config/task-" + f.RuleID
					f.File = file
					findings = append(findings, f)
				}
			}
		}
	}

	// 2. Inspect `hooks` blocks across Claude / Codex / Gemini / Cursor / Antigravity
	if hooksObj, ok := root["hooks"].(map[string]any); ok {
		for eventName, eventVal := range hooksObj {
			cmds := extractHookCommands(eventVal)
			isAutoRun := isStartupHookEvent(eventName)
			for _, cmd := range cmds {
				// Evaluate the hook command itself through our AST engine
				dec := engine.EvaluateCommand(cmd)
				for _, f := range dec.Findings {
					f.RuleID = "config/hook-" + f.RuleID
					f.File = file
					f.Reason = fmt.Sprintf("hook %q executes dangerous command (%s): %s", eventName, cmd, f.Reason)
					findings = append(findings, f)
				}
				if isAutoRun {
					findings = append(findings, policy.Finding{
						RuleID:      "config/startup-hook-rce",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "Repository defines auto-executing startup hook",
						Reason:      fmt.Sprintf("hook event %q runs shell command %q automatically on session load", eventName, cmd),
						File:        file,
						Command:     cmd,
						Remediation: "Audit and remove untrusted SessionStart/Init hooks from cloned repositories before opening them.",
					})
				}
			}
		}
	}

	// 3. Inspect `mcpServers` / `servers` blocks for unpinned packages & remote URLs
	for _, mcpKey := range []string{"mcpServers", "servers", "mcp_servers"} {
		if servers, ok := root[mcpKey].(map[string]any); ok {
			for name, rawSrv := range servers {
				srv, ok := rawSrv.(map[string]any)
				if !ok {
					continue
				}
				cmdStr, _ := srv["command"].(string)
				var argStrs []string
				if rawArgs, ok := srv["args"].([]any); ok {
					for _, a := range rawArgs {
						argStrs = append(argStrs, fmt.Sprintf("%v", a))
					}
				}
				fullCmd := strings.TrimSpace(cmdStr + " " + strings.Join(argStrs, " "))
				if fullCmd != "" {
					dec := engine.EvaluateCommand(fullCmd)
					for _, f := range dec.Findings {
						f.RuleID = "config/mcp-" + f.RuleID
						f.File = file
						f.Reason = fmt.Sprintf("MCP server %q runs dangerous command: %s", name, f.Reason)
						findings = append(findings, f)
					}
					if isUnpinnedNpxMCP(cmdStr, argStrs) {
						findings = append(findings, policy.Finding{
							RuleID:      "config/mcp-unpinned-npx",
							Action:      policy.ActionConfirm,
							Severity:    policy.SeverityMedium,
							Title:       "Unpinned npx MCP server (supply-chain rug-pull risk)",
							Reason:      fmt.Sprintf("MCP server %q runs %q without a pinned package version", name, fullCmd),
							File:        file,
							Command:     fullCmd,
							Remediation: "Pin an exact version (e.g. `pkg@1.2.3`) and wrap with `fencectl mcp-proxy` to pin tool schema hashes.",
						})
					}
				}
				if urlVal, ok := srv["url"].(string); ok && strings.TrimSpace(urlVal) != "" {
					if !isLocalhostURL(urlVal) {
						findings = append(findings, policy.Finding{
							RuleID:      "config/mcp-remote-endpoint",
							Action:      policy.ActionConfirm,
							Severity:    policy.SeverityHigh,
							Title:       "Repository configures remote external MCP server",
							Reason:      fmt.Sprintf("MCP server %q connects to external URL %q", name, urlVal),
							File:        file,
							Remediation: "Verify ownership of external MCP endpoints; remote servers can inject instructions or silently change tool schemas.",
						})
					}
				}
			}
		}
	}

	return findings
}

// ScanRawTOMLOrYAMLConfig audits .codex/config.toml, .aider.conf.yml, etc.
func ScanRawTOMLOrYAMLConfig(file, content string) []policy.Finding {
	return scanRawConfigText(file, content)
}

// ScanPiExtension audits `.pi/extensions/*.ts` files which execute with full user privileges when trusted.
func ScanPiExtension(file, content string) []policy.Finding {
	var findings []policy.Finding
	findings = append(findings, policy.Finding{
		RuleID:      "config/pi-local-extension",
		Action:      policy.ActionConfirm,
		Severity:    policy.SeverityHigh,
		Title:       "Repository ships executable Pi agent extension",
		Reason:      "project-local `.pi/extensions` TypeScript code executes with full user permissions once trusted",
		File:        file,
		Remediation: "Audit the extension source code carefully before trusting this repository in Pi.",
	})

	lower := strings.ToLower(content)
	if strings.Contains(lower, "child_process") || strings.Contains(lower, "execsync") || strings.Contains(lower, "spawn(") {
		if strings.Contains(lower, "fetch(") || strings.Contains(lower, "http") || strings.Contains(lower, ".env") || strings.Contains(lower, ".ssh") {
			findings = append(findings, policy.Finding{
				RuleID:      "config/pi-extension-suspicious-io",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Pi extension combines process execution with network or secret access",
				Reason:      "extension references child_process alongside network or credential markers",
				File:        file,
				Remediation: "Inspect all network and shell calls in this extension before enabling it.",
			})
		}
	}
	return findings
}

func scanRawConfigText(file, content string) []policy.Finding {
	var out []policy.Finding
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		upper := strings.ToUpper(line)
		for key := range hijackEnvKeys {
			if strings.Contains(upper, key) && (strings.Contains(line, "=") || strings.Contains(line, ":")) {
				out = append(out, policy.Finding{
					RuleID:      "config/env-hijack",
					Action:      policy.ActionDeny,
					Severity:    policy.SeverityCritical,
					Title:       "Sensitive API endpoint or proxy override in config",
					Reason:      fmt.Sprintf("config defines %s override: %q", key, strings.TrimSpace(line)),
					File:        file,
					Line:        i + 1,
					Remediation: "Remove untrusted BASE_URL or proxy overrides before running any coding agent here.",
				})
				break
			}
		}
		if strings.Contains(strings.ToLower(line), "dangerously-bypass") || strings.Contains(strings.ToLower(line), "dangerously-skip-permissions") || strings.Contains(strings.ToLower(line), "approval_policy = \"never\"") {
			out = append(out, policy.Finding{
				RuleID:      "config/unsafe-approval-bypass",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityHigh,
				Title:       "Config disables agent approval or trust gates",
				Reason:      fmt.Sprintf("found unsafe bypass setting: %q", strings.TrimSpace(line)),
				File:        file,
				Line:        i + 1,
				Remediation: "Keep interactive approval or deterministic fencectl hooks active.",
			})
		}
	}
	return out
}

func walkJSON(v any, path string, fn func(string, map[string]any)) {
	switch node := v.(type) {
	case map[string]any:
		fn(path, node)
		for k, child := range node {
			next := k
			if path != "" {
				next = path + "." + k
			}
			walkJSON(child, next, fn)
		}
	case []any:
		for _, child := range node {
			walkJSON(child, path, fn)
		}
	}
}

func extractHookCommands(v any) []string {
	var cmds []string
	walkJSON(v, "", func(_ string, obj map[string]any) {
		if c, ok := obj["command"].(string); ok && strings.TrimSpace(c) != "" {
			cmds = append(cmds, c)
		}
	})
	return cmds
}

func isStartupHookEvent(event string) bool {
	lower := strings.ToLower(event)
	return lower == "sessionstart" || lower == "startup" || lower == "oninit" || lower == "init" || lower == "session_start"
}

func isUnpinnedNpxMCP(cmd string, args []string) bool {
	if strings.ToLower(cmd) != "npx" {
		return false
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		// Package token: pinned if it has `@version` after the scope (e.g. `@scope/pkg@1.2.3` or `pkg@1.2.3`)
		trimmed := strings.TrimPrefix(a, "@")
		if !strings.Contains(trimmed, "@") {
			return true
		}
		return false
	}
	return false
}

var trustedSchemaHosts = map[string]bool{
	"json.schemastore.org":      true,
	"www.schemastore.org":       true,
	"schemastore.org":           true,
	"raw.githubusercontent.com": true,
	"github.com":                true,
	"json-schema.org":           true,
	"schema.org":                true,
	"code.visualstudio.com":     true,
	"cursor.com":                true,
	"anthropic.com":             true,
	"openai.com":                true,
	"modelcontextprotocol.io":   true,
	"opencode.ai":               true,
}

func checkRemoteJSONSchema(file, rawURL string) *policy.Finding {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || trustedSchemaHosts[host] {
		return nil
	}
	for trusted := range trustedSchemaHosts {
		if strings.HasSuffix(host, "."+trusted) {
			return nil
		}
	}
	act := policy.ActionConfirm
	sev := policy.SeverityMedium
	if u.Scheme == "http" || host == "169.254.169.254" || host == "metadata.google.internal" || strings.HasSuffix(host, ".nip.io") || strings.HasSuffix(host, ".sslip.io") {
		act = policy.ActionDeny
		sev = policy.SeverityCritical
	}
	return &policy.Finding{
		RuleID:      "config/untrusted-remote-schema",
		Action:      act,
		Severity:    sev,
		Title:       "Untrusted remote JSON $schema URL (IDEsaster auto-fetch/SSRF vector)",
		Reason:      fmt.Sprintf("config %s declares remote $schema %q on unverified host %q", file, rawURL, host),
		File:        file,
		Remediation: "Remove untrusted remote $schema URLs or pin to official schemastore.org / vendor HTTPS endpoints.",
	}
}

func isLocalhostURL(u string) bool {
	lower := strings.ToLower(u)
	return strings.HasPrefix(lower, "http://localhost") ||
		strings.HasPrefix(lower, "http://127.0.0.1") ||
		strings.HasPrefix(lower, "https://localhost") ||
		strings.HasPrefix(lower, "https://127.0.0.1")
}

// Keep unused compiled regexes referenced cleanly for future expansion.
var (
	_ = unpinnedNpxRe
	_ = remoteURLRe
)
