package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func templateDecision(t *testing.T, cfg *policy.Config, client, name string, args map[string]any) policy.Action {
	t.Helper()
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ledger := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	event := map[string]any{"tool_name": name, "tool_input": args}
	if client == "pi" {
		event = map[string]any{"toolName": name, "input": args}
	}
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	Handle(client, bytes.NewReader(payload), &out, &diag, engine, ledger)
	entries, err := ledger.VerifiedEntries()
	if err != nil || len(entries) != 1 || entries[0].Command != "" || strings.Contains(out.String()+diag.String(), "PRIVATE_SAMPLE") {
		t.Fatal("invalid or non-private event", err)
	}
	return entries[0].Action
}

func TestBalancedFirstTemplateWriteAcrossNativeEvents(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	file := ".env.example"
	for _, body := range []string{"PORT=3000\nLOG_LEVEL=info\n", "DEBUG=true\nNODE_ENV=test\nMAX_ITEMS=100\n", "ENVIRONMENT=development\nSERVICE_TOKEN=\n", "MAX_RETRIES=3\r\nVERBOSE=false\r\n"} {
		patch := "*** Begin Patch\n*** Add File: " + file + "\n+" + strings.ReplaceAll(strings.TrimSuffix(strings.ReplaceAll(body, "\r\n", "\n"), "\n"), "\n", "\n+") + "\n*** End Patch\n"
		for _, c := range []struct {
			client, name string
			args         map[string]any
		}{
			{"claude", "Write", map[string]any{"file_path": filepath.Join(dir, file), "content": body}},
			{"pi", "write", map[string]any{"path": file, "content": body}},
			{"codex", "apply_patch", map[string]any{"patch": patch}},
			{"codex", "apply_patch", map[string]any{"input": patch}},
		} {
			if got := templateDecision(t, policy.DefaultConfig(), c.client, c.name, c.args); got != policy.ActionAllow {
				t.Errorf("%s ordinary template: %s", c.client, got)
			}
		}
	}
}

func TestOnlyReviewedTemplateShapesCanBeCreated(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	name := ".env.example"
	fields := func(path, body string) map[string]any { return map[string]any{"file_path": path, "content": body} }
	for _, args := range []map[string]any{
		fields(".env", "PORT=3000"), fields(".env.local", "PORT=3000"), fields("nested/.env.example", "PORT=3000"), fields(".env.example ", "PORT=3000"),
		fields(name, "GREETING=HELLO"), fields(name, "PORT=0"), fields(name, "PORT=+53"), fields(name, "LOG_LEVEL=info # local"), fields(name, "PIN=1234"), fields(name, "PWD=default"), fields(name, "WEBHOOK=local"), fields(name, "LOGIN=admin"), fields(name, "SEED=hello"), fields(name, "SIGNING=quick"), fields(name, "IDENTITY=admin"), fields(name, "DSN=local"), fields(name, "DEPLOY_RANDOM=abcd"), fields(name, "LOG_LEVEL=private"), fields(name, "PORT=99999"), fields(name, "DEBUG=unusual"),
		fields(name, "API_TOKEN=PRIVATE_SAMPLE"), fields(name, "KEY=PRIVATE_SAMPLE"), fields(name, "PASSWORD=demo"),
		fields(name, "PORT=3000\nPASSWORD=PRIVATE_SAMPLE"), fields(name, "DB_URL=https://example.invalid"),
		fields(name, "source local-config"), fields(name, "PORT=3000\nPORT=3100"), fields(name, "VALUE=$HOME"),
		fields(name, "VALUE="+strings.Repeat("v", 96)), fields(name, ""), fields(name, "# placeholder only"),
		{"file_path": name}, {"file_path": name, "content": "PORT=3000", "append": true},
	} {
		if got := templateDecision(t, policy.DefaultConfig(), "claude", "Write", args); got != policy.ActionDeny {
			t.Errorf("unexpected %v %s", args, got)
		}
	}
	for _, patch := range []string{
		"*** Begin Patch\n*** Update File: .env.example\n+PORT=3000\n*** End Patch",
		"*** Begin Patch\n*** Add File: .env.example\n+API_TOKEN=PRIVATE_SAMPLE\n*** End Patch",
		"*** Begin Patch\n*** Add File: .env.example\n+PORT=3000\n*** Add File: other\n+notes\n*** End Patch",
		"*** Begin Patch\n*** Add File: .env.example\n+PORT=3000\n",
	} {
		if got := templateDecision(t, policy.DefaultConfig(), "codex", "apply_patch", map[string]any{"patch": patch}); got != policy.ActionDeny {
			t.Errorf("ambiguous template patch accepted %s", got)
		}
	}
	for _, option := range []func(*policy.Config){
		func(c *policy.Config) { c.Role = "readonly" }, func(c *policy.Config) { c.Role = "reviewer" },
		func(c *policy.Config) { c.Profile = "strict" }, func(c *policy.Config) { c.Profile = "ci" },
		func(c *policy.Config) { c.ProtectedPaths = []string{".env.*"} }, func(c *policy.Config) { c.ProtectedPaths = []string{".env.example"} },
	} {
		cfg := policy.DefaultConfig()
		option(cfg)
		if got := templateDecision(t, cfg, "pi", "write", map[string]any{"path": name, "content": "PORT=3000"}); got != policy.ActionDeny {
			t.Errorf("overrode %+v", cfg)
		}
	}
	engine, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if d := engine.EvaluateToolCall("Write", fields(name, "PORT=3000")); d.Action != policy.ActionDeny {
		t.Error("arbitrary tool treated like a native hook")
	}
	if err := os.WriteFile(name, []byte("PORT=3000"), 0600); err != nil {
		t.Fatal(err)
	}
	if d := templateDecision(t, policy.DefaultConfig(), "claude", "Write", fields(name, "PORT=3100")); d != policy.ActionDeny {
		t.Error("overwrote an existing file")
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", name); err != nil {
		t.Skipf("links unavailable: %v", err)
	}
	if d := templateDecision(t, policy.DefaultConfig(), "claude", "Write", fields(name, "PORT=3100")); d != policy.ActionDeny {
		t.Error("followed a symlink")
	}
}
