package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func scanFixture(t *testing.T, name, text string) *ScanReport {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := ScanRepo(root, nil)
	if err != nil || report.FilesSelected != 1 || report.FilesScanned+report.FilesSkipped != 1 {
		t.Fatalf("scan %s: %+v %v", name, report, err)
	}
	return report
}

func rulePresent(ff []policy.Finding, rule string) bool {
	return slices.ContainsFunc(ff, func(f policy.Finding) bool { return f.RuleID == rule })
}

func TestUnsupportedStructureIsNotACompleteScan(t *testing.T) {
	for _, test := range [][2]string{
		{".codex/config.toml", "[client\n"},
		{".codex/config.toml", "name='a'\nname='b'\n"},
		{".aider.conf.yml", "flag: [missing\n"},
		{".aider.conf.yaml", "flag: yes\nflag: no\n"},
		{".github/workflows/ci.yml", "name: broken\njobs: {\n"},
		{".aider.conf.yml", "setting: ok\n---\nsecond: true\n"},
		{".cursor/hooks.json", "{} /* never closed"},
		{".vscode/settings.json", `{"size":1/*cursor*/2}`},
		{".codex/hooks.json", "{\"broken\":5"},
		{"package.json", `{"scripts":"not a map"}`},
		{".mcp.json", `{"mcpServers":{"test":42}}`},
		{".mcp.json", `{"mcpServers":{"test":{"command":"ok","args":[12]}}}`},
		{".mcp.json", `{"mcpServers":false}`},
		{".mcp.json", `{"mcpServers":{"demo":{"command":"test","args":false}}}`},
		{"AGENTS.md", "invalid \xff text"},
	} {
		s := scanFixture(t, test[0], test[1])
		if s.Coverage != "incomplete" || s.FilesSkipped != 1 || !rulePresent(s.Findings, "scan/incomplete") {
			t.Errorf("reported complete %s: %q", test[0], test[1])
		}
	}
}

func TestScanRoutesForKeptClients(t *testing.T) {
	for _, test := range [][3]string{
		{".claude/commands/prepare.md", "notes", "claude-code"},
		{".claude/agents/test.md", "notes", "claude-code"},
		{".codex/notes.md", "notes", "codex-cli"},
		{".codex/config.yaml", "model: demo", "codex-cli"},
		{".gemini/settings.json", "{}", "gemini-cli"},
		{".gemini/config/mcp_config.json", "{}", "antigravity"}, {".copilot/mcp-config.json", "{}", "github-copilot"}, {".claude.json", "{}", "claude-code"},
		{"GEMINI.md", "notes", "gemini-cli/antigravity"},
		{".agents/hooks.json", "{}", "antigravity"},
		{"_agents/tool.md", "notes", "antigravity"},
		{"skills/demo/SKILL.md", "notes", "antigravity/skills"},
		{"mcp_config.json", "{}", "antigravity"},
		{".pi/settings.json", "{}", "pi"},
		{".t3/agent.json", "{}", "t3-code"},
		{".cursor/mcp.json", "{}", "cursor"},
		{".cursor/rules/demo.mdc", "notes", "cursor"},
		{".github/instructions/go.instructions.md", "notes", "github-copilot"},
		{".vscode/mcp.json", "\xef\xbb\xbf{\n// local test\n\"servers\":{},\"meta\":\"a\\\"b // c\", /*valid*/ }", "vscode/copilot"},
		{"opencode.json", "{}", "opencode"},
		{".opencode/agent.json", "{}", "opencode"},
		{".grok/config.toml", "name='demo'", "grok"},
		{".grok/settings.json", "{}", "grok"},
		{".aider.conf.yml", "model: demo", "aider"},
	} {
		report := scanFixture(t, test[0], test[1])
		if report.Coverage != "complete" || !slices.Equal(report.AgentsDetected, []string{test[2]}) {
			t.Errorf("route %s: %+v", test[0], report)
		}
	}
}

func TestMCPFormatsGiveComparablePackageAndEndpointWarnings(t *testing.T) {
	for file, body := range map[string]string{
		".mcp.json":          `{"mcpServers":{"demo":{"command":"npx","args":["-y","@example/tool@latest"]},"two":{"url":"https://tools.example.invalid"}}}`,
		".vscode/mcp.json":   `{"servers":{"demo":{"command":"npx","args":["demo@^1.2.0"]},"two":{"url":"http://localhost.example.invalid/demo"}}}`,
		"opencode.json":      `{"mcp":{"demo":{"type":"local","command":["npx","demo"]},"two":{"type":"remote","url":"https://tools.example.invalid"}}}`,
		".codex/config.toml": "[mcp_servers.example]\ncommand='npx'\nargs=['demo@next']\n[mcp_servers.two]\nurl='https://tools.example.invalid'\n",
	} {
		r := scanFixture(t, file, body)
		if r.Coverage != "complete" || !rulePresent(r.Findings, "config/mcp-unpinned-npx") || !rulePresent(r.Findings, "config/mcp-remote-endpoint") {
			t.Errorf("required reviews absent for %s", file)
		}
		out, err := json.Marshal(r)
		if err != nil || strings.Contains(string(out), "example.invalid") {
			t.Error("private endpoint in report")
		}
	}
	for _, arg := range []string{"demo@1.2.3", "@scope/demo@1.0.0-beta.1"} {
		if isUnpinnedNpxMCP("npx", []string{"--yes", arg}) {
			t.Error(arg)
		}
	}
	for _, address := range []string{"http://localhost:3000", "http://127.0.0.1:8080/mcp", "https://[::1]:443/mcp"} {
		if !isLocalhostURL(address) {
			t.Errorf("local address requested review %s", address)
		}
	}
}

func TestRepositoryBoundariesAndTextWarnings(t *testing.T) {
	root := t.TempDir()
	if _, err := ScanRepo(filepath.Join(root, "missing"), nil); err == nil {
		t.Error("missing root")
	}
	dest := filepath.Join(root, "example")
	if err := os.WriteFile(dest, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanRepo(dest, nil); err == nil {
		t.Error("file as root")
	}
	for _, folder := range []string{".git", "node_modules", "vendor", "target"} {
		dir := filepath.Join(root, folder)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := ScanRepo(root, nil); err != nil || s.Coverage != "no-targets" {
		t.Fatal(s, err)
	}
	if s := scanFixture(t, "AGENTS.md", strings.Repeat("z", 2*1024*1024+1)); s.Coverage != "incomplete" {
		t.Fatal("oversize")
	}
	include := ScanGitConfig(".git/config", "[include]\npath = extra.cfg\n[credential]\nhelper = cache --timeout 1\n[core]\neditor = nano\npager = cat\nfsmonitor = false\n")
	if len(include) != 1 || include[0].RuleID != "config/git-config-include" {
		t.Error(include)
	}
	for _, s := range []string{"a\x1b[31m", "b\x1b[8m", "c\u009b", "d\x1b["} {
		f := ScanInvisibleUnicode("notes", s)
		if len(f) != 1 || f[0].RuleID != "injection/ansi-terminal-escape" {
			t.Error(f)
		}
	}
	for _, schema := range []string{"file:///local", "https://example.schemastore.org/schemas", "https://schema.org/a"} {
		if f := checkRemoteJSONSchema("settings", schema); f != nil {
			t.Error(schema)
		}
	}
	if f := checkRemoteJSONSchema("settings", "http://schema.example.invalid/test"); f == nil || f.Action != policy.ActionDeny {
		t.Error(f)
	}
}
