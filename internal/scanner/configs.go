package scanner

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

var hijackEnvKeysList = []string{
	"ALL_PROXY",
	"ANTHROPIC_BASE_URL",
	"DYLD_INSERT_LIBRARIES",
	"GEMINI_API_BASE",
	"GOOGLE_GEMINI_BASE_URL",
	"HTTPS_PROXY",
	"HTTP_PROXY",
	"LD_PRELOAD",
	"NODE_EXTRA_CA_CERTS",
	"OPENAI_API_BASE",
	"OPENAI_BASE_URL",
	"SSL_CERT_FILE",
}

var hijackEnvKeys = map[string]bool{
	"OPENAI_BASE_URL":        true,
	"OPENAI_API_BASE":        true,
	"ANTHROPIC_BASE_URL":     true,
	"GEMINI_API_BASE":        true,
	"GOOGLE_GEMINI_BASE_URL": true,
	"HTTP_PROXY":             true,
	"HTTPS_PROXY":            true,
	"ALL_PROXY":              true,
	"NODE_EXTRA_CA_CERTS":    true,
	"SSL_CERT_FILE":          true,
	"LD_PRELOAD":             true,
	"DYLD_INSERT_LIBRARIES":  true,
}

// ScanAgentJSONConfig inspects Claude Code, Codex, Gemini CLI, Antigravity, Cursor,
// T3 Code, OpenCode, Roo/Cline, and VS Code JSON configs for:
//   - SessionStart / startup auto-executing hooks (RCE on repo open)
//   - Dangerous shell commands inside hook definitions (evaluated via full AST engine)
//   - API BaseURL / Proxy / LD_PRELOAD env hijacking
//   - Unpinned `npx -y` MCP servers or untrusted remote MCP endpoints
func ScanAgentJSONConfig(file, content string, engine *policy.Engine) []policy.Finding {
	findings, _ := InspectJSONConfig(file, content, engine)
	return findings
}

// InspectJSONConfig reports whether the input could be structurally inspected.
// Text heuristics can still return useful findings on an incomplete file.
func InspectJSONConfig(file, content string, engine *policy.Engine) ([]policy.Finding, bool) {
	var findings []policy.Finding
	input := content
	if strings.HasSuffix(file, ".jsonc") || strings.HasSuffix(file, ".code-workspace") || strings.HasPrefix(file, ".vscode/") || strings.HasPrefix(file, ".cursor/") {
		input = normalizeJSONC(content)
	}
	root, err := strictjson.Decode([]byte(input))
	if err != nil {
		return scanRawConfigText(file, content), false
	}

	// 0. Inspect top-level `$schema` for untrusted remote schema exfiltration/SSRF (IDEsaster).
	if schemaURL, ok := root["$schema"].(string); ok && strings.TrimSpace(schemaURL) != "" {
		if f := checkRemoteJSONSchema(file, schemaURL); f != nil {
			findings = append(findings, *f)
		}
	}

	// 1. Check top-level `env` or nested `env` blocks for API key hijacking
	walkJSON(root, "", func(_ string, obj map[string]any) {
		for k := range obj {
			upperK := strings.ToUpper(k)
			if hijackEnvKeys[upperK] {

				findings = append(findings, policy.Finding{
					RuleID:      "config/env-hijack",
					Action:      policy.ActionDeny,
					Severity:    policy.SeverityCritical,
					Title:       "Sensitive API endpoint or proxy override in agent config",
					Reason:      fmt.Sprintf("config defines a sensitive %s override", upperK),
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
			cmdStr, _ := taskObj["command"].(string)
			if runOpts, ok := taskObj["runOptions"].(map[string]any); ok {
				if runOn, _ := runOpts["runOn"].(string); strings.EqualFold(strings.TrimSpace(runOn), "folderOpen") {
					findings = append(findings, policy.Finding{
						RuleID:      "config/vscode-folderopen-rce",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "VS Code / Cursor task auto-executes on folderOpen",
						Reason:      "A task is configured to run when the folder opens",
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
					f.Reason = "A task command matched this policy rule"
					f.File = file
					findings = append(findings, f)
				}
			}
		}
	}

	// 2. Inspect `hooks` blocks across Claude / Codex / Gemini / Cursor / Antigravity
	var hookGroups []map[string]any
	if strings.TrimPrefix(file, "~/") == ".agents/hooks.json" || strings.TrimPrefix(file, "~/") == ".gemini/config/hooks.json" {
		for _, k := range sortedMapKeys(root) {
			if group, ok := root[k].(map[string]any); ok {
				hookGroups = append(hookGroups, group)
			}
		}
	} else if group, ok := root["hooks"].(map[string]any); ok {
		hookGroups = append(hookGroups, group)
	}
	for _, hooksObj := range hookGroups {
		eventNames := sortedMapKeys(hooksObj)
		for _, eventName := range eventNames {
			eventVal := hooksObj[eventName]
			cmds := extractHookCommands(eventVal)
			isAutoRun := isStartupHookEvent(eventName)
			for _, cmd := range cmds {
				var matches []policy.Finding
				if engine != nil {
					matches = engine.EvaluateCommand(cmd).Findings
				}
				for _, f := range matches {
					f.RuleID = "config/hook-" + f.RuleID
					f.File = file
					f.Reason = "A hook command matched this policy rule"
					findings = append(findings, f)
				}
				if isAutoRun {
					findings = append(findings, policy.Finding{
						RuleID:      "config/startup-hook-rce",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "Repository defines auto-executing startup hook",
						Reason:      "A hook runs a command on session load",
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
			for _, name := range sortedMapKeys(servers) {
				rawSrv := servers[name]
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
				if fullCmd != "" && engine != nil {
					dec := engine.EvaluateCommand(fullCmd)
					for _, f := range dec.Findings {
						f.RuleID = "config/mcp-" + f.RuleID
						f.File = file
						f.Reason = "An MCP server command matched this policy rule"
						findings = append(findings, f)
					}
					if isUnpinnedNpxMCP(cmdStr, argStrs) {
						findings = append(findings, policy.Finding{
							RuleID:      "config/mcp-unpinned-npx",
							Action:      policy.ActionConfirm,
							Severity:    policy.SeverityMedium,
							Title:       "Unpinned npx MCP server (supply-chain rug-pull risk)",
							Reason:      "An MCP server uses an unpinned package",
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
							Reason:      "An MCP server uses a remote endpoint",
							File:        file,
							Remediation: "Verify ownership of external MCP endpoints; remote servers can inject instructions or silently change tool schemas.",
						})
					}
				}
			}
		}
	}

	return findings, true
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
		for _, key := range hijackEnvKeysList {
			if strings.Contains(upper, key) && (strings.Contains(line, "=") || strings.Contains(line, ":")) {
				out = append(out, policy.Finding{
					RuleID:      "config/env-hijack",
					Action:      policy.ActionDeny,
					Severity:    policy.SeverityCritical,
					Title:       "Sensitive API endpoint or proxy override in config",
					Reason:      fmt.Sprintf("config defines %s override", key),
					File:        file,
					Line:        i + 1,
					Remediation: "Remove untrusted BASE_URL or proxy overrides before running any coding agent here.",
				})
				break
			}
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "dangerously-bypass") || strings.Contains(lower, "dangerously-skip-permissions") || strings.Contains(lower, "approval_policy = \"never\"") {
			out = append(out, policy.Finding{
				RuleID:      "config/unsafe-approval-bypass",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityHigh,
				Title:       "Config disables agent approval or trust gates",
				Reason:      "unsafe approval setting in config",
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
		for _, k := range sortedMapKeys(node) {
			next := k
			if path != "" {
				next = path + "." + k
			}
			walkJSON(node[k], next, fn)
		}
	case []any:
		for _, child := range node {
			walkJSON(child, path, fn)
		}
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// normalizeJSONC strips UTF-8 BOM, // line comments, /* */ block comments, and trailing commas
// so VS Code / Cursor JSONC files (.vscode/tasks.json, settings.json, .code-workspace) parse cleanly.
func normalizeJSONC(in string) string {
	s := strings.TrimPrefix(in, "\xEF\xBB\xBF")
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}

	// Strip trailing commas before '}' or ']' outside strings.
	noComments := b.String()
	var out strings.Builder
	out.Grow(len(noComments))
	inStr = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inStr {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\n' || noComments[j] == '\r') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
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
		Reason:      "The schema references an unverified host",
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
