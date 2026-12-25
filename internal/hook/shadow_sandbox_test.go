package hook

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestClaudeHookBlocksDangerouslyDisableSandbox(t *testing.T) {
	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"tool_name":"Bash","tool_input":{"command":"ls -la","dangerouslyDisableSandbox":true}}`
	var stdout, stderr bytes.Buffer
	code := Handle("claude", strings.NewReader(payload), &stdout, &stderr, eng, nil)
	if code != 0 {
		t.Fatalf("expected claude exit 0 with JSON deny, got %d", code)
	}
	if !strings.Contains(stdout.String(), `"permissionDecision":"deny"`) || !strings.Contains(stdout.String(), "tool/sandbox-disable-attempt") {
		t.Fatalf("expected CVE-2026-42074 deny response, got: %s", stdout.String())
	}
}

func TestHookShadowModeAuditsWithoutBlocking(t *testing.T) {
	cfg := policy.DefaultConfig()
	cfg.Mode = "shadow"
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ledger := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))

	payload := `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`
	var stdout, stderr bytes.Buffer
	code := Handle("codex", strings.NewReader(payload), &stdout, &stderr, eng, ledger)
	if code != 0 {
		t.Fatalf("expected shadow mode exit 0 (non-blocking), got %d", code)
	}
	if !strings.Contains(stderr.String(), "[SHADOW DENY]") {
		t.Fatalf("expected shadow notice on stderr, got: %q", stderr.String())
	}
	entries, err := ledger.ReadAll()
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 shadow audit record, got len=%d err=%v", len(entries), err)
	}
	if entries[0].Source != "hook:shadow:codex:Bash" || entries[0].Action != policy.ActionDeny {
		t.Fatalf("unexpected shadow ledger entry: %+v", entries[0])
	}
}
