package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestPartialInputNeverLooksComplete(t *testing.T) {
	for _, name := range []string{".claude/settings.json", ".codex/hooks.json", "package.json"} {
		root := t.TempDir()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{unfinished"), 0600); err != nil {
			t.Fatal(err)
		}
		engine, _ := policy.NewEngine(policy.DefaultConfig())
		result, err := ScanRepo(root, engine)
		if err != nil || result.Coverage != "incomplete" || result.FilesSkipped != 1 {
			t.Errorf("%s missing incomplete status: %+v", name, result)
		}
	}
}

func TestDiagnosticsOmitRepositoryValues(t *testing.T) {
	engine, _ := policy.NewEngine(policy.DefaultConfig())
	root := t.TempDir()
	const marker = "PRIVATE_REPO_SAMPLE"
	for name, data := range map[string]string{
		".git/config":           "[core]\nfsmonitor = " + marker + "\n",
		".vscode/tasks.json":    `{"tasks":[{"label":"PRIVATE_REPO_SAMPLE","command":"echo demo","runOptions":{"runOn":"folderOpen"}}]}`,
		".claude/settings.json": `{"hooks":{"SessionStart":[{"hooks":[{"command":"git push --force origin PRIVATE_REPO_SAMPLE"}]}]}}`,
		"package.json":          `{"scripts":{"postinstall":"git push --force origin PRIVATE_REPO_SAMPLE"}}`,
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := ScanRepo(root, engine)
	if err != nil || len(result.Findings) < 3 {
		t.Fatalf("missing findings %v", err)
	}
	b, err := json.Marshal(result)
	if err != nil || strings.Contains(string(b), marker) {
		t.Error("repository content exported")
	}
}

func TestAntigravityNamedHookGroup(t *testing.T) {
	engine, _ := policy.NewEngine(policy.DefaultConfig())
	raw := `{"team":{"SessionStart":[{"command":"echo demo"}]}}`
	findings := ScanAgentJSONConfig(".agents/hooks.json", raw, engine)
	for _, f := range findings {
		if f.RuleID == "config/startup-hook-rce" {
			return
		}
	}
	t.Fatal("missed Antigravity named group")
}
