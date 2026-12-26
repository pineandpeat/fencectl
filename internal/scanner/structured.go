package scanner

import (
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"

	"github.com/pineandpeat/fencectl/internal/ast"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// Workflows and client settings are single mapping documents. Decode every
// mapping so duplicate fields and a second document are not silently ignored.
func yamlMapping(text string) (map[string]any, bool) {
	dec := yaml.NewDecoder(strings.NewReader(text))
	var root map[string]any
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil, false
	}
	return root, dec.Decode(new(yaml.Node)) == io.EOF
}

// InspectConfig preserves textual warnings even if the structure is malformed.
// Parsing a file does not validate all of a particular client's settings.
func InspectConfig(file, text string, engine *policy.Engine) ([]policy.Finding, bool) {
	switch strings.ToLower(path.Ext(file)) {
	case ".toml", ".yaml", ".yml":
		findings := scanRawConfigText(file, text)
		var root map[string]any
		var valid bool
		if strings.EqualFold(path.Ext(file), ".toml") {
			valid = toml.Unmarshal([]byte(text), &root) == nil
		} else {
			root, valid = yamlMapping(text)
		}
		if !valid {
			return findings, false
		}
		extra, complete := inspectServers(file, root, engine)
		return append(findings, extra...), complete
	default:
		return InspectJSONConfig(file, text, engine)
	}
}

// OpenCode uses one command array. Other clients use command plus args.
// Never concatenate arbitrary JSON values into a shell expression.
func serverArgs(server map[string]any, arrayCommand bool) ([]string, bool) {
	raw, hasCmd := server["command"]
	params, hasArgs := server["args"]
	if !hasCmd {
		return nil, !hasArgs
	}
	var words []string
	if arrayCommand {
		if hasArgs {
			return nil, false
		}
		params = raw
		hasArgs = true
	} else {
		cmd, ok := raw.(string)
		if !ok {
			return nil, false
		}
		words = []string{cmd}
	}
	if hasArgs {
		values, ok := params.([]any)
		if !ok {
			return nil, false
		}
		for _, v := range values {
			value, ok := v.(string)
			if !ok {
				return nil, false
			}
			words = append(words, value)
		}
	}
	return words, len(words) > 0 && strings.TrimSpace(words[0]) != ""
}

func inspectServers(file string, root map[string]any, engine *policy.Engine) ([]policy.Finding, bool) {
	var findings []policy.Finding
	complete := true
	keys := []string{"mcpServers", "servers", "mcp_servers"}
	name := strings.ToLower(file)
	if path.Base(name) == "opencode.json" || path.Base(name) == "opencode.jsonc" || strings.HasPrefix(name, ".opencode/") {
		keys = append(keys, "mcp")
	}
	for _, key := range keys {
		value, found := root[key]
		if !found {
			continue
		}
		servers, ok := value.(map[string]any)
		if !ok {
			complete = false
			continue
		}
		for _, id := range sortedMapKeys(servers) {
			server, ok := servers[id].(map[string]any)
			if !ok {
				complete = false
				continue
			}
			words, valid := serverArgs(server, key == "mcp")
			if !valid {
				complete = false
			} else if len(words) > 0 {
				if engine != nil {
					for _, f := range engine.EvaluateCommand(ast.JoinArgs(words)).Findings {
						f.RuleID = "config/mcp-" + f.RuleID
						f.File = file
						f.Reason = "An MCP server command matched this policy rule"
						f.Command = ""
						findings = append(findings, f)
					}
				}
				if isUnpinnedNpxMCP(words[0], words[1:]) {
					findings = append(findings, policy.Finding{
						RuleID: "config/mcp-unpinned-npx", Action: policy.ActionConfirm, Severity: policy.SeverityMedium,
						Title: "Unpinned npx MCP server", Reason: "An MCP server uses a package without an exact version",
						File: file, Remediation: "Review the package and pin an exact version such as pkg@1.2.3.",
					})
				}
			}
			if raw, found := server["url"]; found {
				address, ok := raw.(string)
				if !ok || strings.TrimSpace(address) == "" {
					complete = false
					continue
				}
				if !isLocalhostURL(address) {
					findings = append(findings, policy.Finding{
						RuleID: "config/mcp-remote-endpoint", Action: policy.ActionConfirm, Severity: policy.SeverityHigh,
						Title: "External MCP server configured", Reason: "An MCP server uses a remote endpoint",
						File: file, Remediation: "Verify the destination and review its tool list before enabling the server.",
					})
				}
			}
		}
	}
	return findings, complete
}

var exactPackage = regexp.MustCompile(`^(?:@[^/ @]+/)?[^/ @]+@[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func isUnpinnedNpxMCP(cmd string, args []string) bool {
	exe := strings.ToLower(path.Base(strings.ReplaceAll(cmd, `\`, "/")))
	if exe != "npx" && exe != "npx.cmd" && exe != "npx.exe" {
		return false
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return !exactPackage.MatchString(arg)
	}
	return false
}

func isLocalhostURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
