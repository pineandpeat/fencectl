package scanner

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestRemoteServerKeysInInstalledClientProfiles(t *testing.T) {
	for _, pair := range [][2]string{
		{".gemini/settings.json", `{"mcpServers":{"api":{"httpUrl":"https://private.example.invalid/mcp"}}}`},
		{".gemini/config/mcp_config.json", `{"mcpServers":{"api":{"serverUrl":"https://private.example.invalid/mcp"}}}`},
		{"opencode.jsonc", `{"mcp":{"servers":{"api":{"type":"remote","url":"https://private.example.invalid/mcp"},"build":{"type":"local","command":["npx","@demo/tools"]}}}}`},
		{"opencode.json", `{"mcp":{"servers":{"type":"remote","url":"https://private.example.invalid/mcp"}}}`},
	} {
		report := scanFixture(t, pair[0], pair[1])
		if report.Coverage != "complete" || !rulePresent(report.Findings, "config/mcp-remote-endpoint") {
			t.Errorf("missed endpoint in %s", pair[0])
		}
		if pair[0] == "opencode.jsonc" && !rulePresent(report.Findings, "config/mcp-unpinned-npx") {
			t.Error("missed nested command")
		}
		out, err := json.Marshal(report)
		if err != nil || strings.Contains(string(out), "private.example.invalid") {
			t.Error("printed endpoint")
		}
	}
}

func TestMalformedOrMixedMCPTransportsAreIncomplete(t *testing.T) {
	for _, pair := range [][2]string{
		{".mcp.json", `{"mcpServers":{"test":{}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"url":"   "}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"url":123}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"url":"https://"}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"url":"file:///test"}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"url":"https://test.invalid","command":"local"}}}`},
		{".mcp.json", `{"mcpServers":{"test":{"command":["local"]}}}`},
		{".gemini/settings.json", `{"mcpServers":{"test":{"httpUrl":"http://localhost:3030","url":"https://api.invalid"}}}`},
		{".gemini/config/mcp_config.json", `{"mcpServers":{"test":{"serverUrl":false}}}`},
		{"opencode.json", `{"mcp":{"test":{"command":["node"],"args":[]}}}`},
		{"opencode.json", `{"mcp":{"servers":{"test":{"command":"node"}}}}`},
		{"opencode.json", `{"mcp":{"servers":[]}}`},
	} {
		report := scanFixture(t, pair[0], pair[1])
		if report.Coverage != "incomplete" || report.FilesSkipped != 1 || !rulePresent(report.Findings, "scan/incomplete") {
			t.Errorf("claimed complete: %s", pair[1])
		}
	}
}

func TestServerCommandsAndLocalOnlyEndpoints(t *testing.T) {
	cfg := policy.DefaultConfig()
	cfg.CustomRules = []policy.CustomRule{{ID: "require-review", Title: "Review", Commands: []string{"fixture-tool"}, Severity: policy.SeverityMedium, Action: policy.ActionConfirm}}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"mcpServers":{"test":{"command":"fixture-tool","args":["a b","private-operator"]},"two":{"httpUrl":"https://[::1]/mcp"}}}`
	findings, complete := InspectConfig(".gemini/settings.json", body, engine)
	if !complete || len(findings) != 1 || !strings.HasPrefix(findings[0].RuleID, "config/mcp-") || findings[0].Command != "" || strings.Contains(findings[0].Reason, "private-operator") {
		t.Errorf("unexpected review %+v", findings)
	}
	if isUnpinnedNpxMCP("npx", []string{"--version"}) || isUnpinnedNpxMCP("node", []string{"tool"}) {
		t.Fatal("reported package without a package argument")
	}
	for _, raw := range []string{"http://", "::broken", "ftp://localhost", "http://user@other.invalid"} {
		if isLocalhostURL(raw) {
			t.Error("admitted unverified local endpoint")
		}
	}
}
