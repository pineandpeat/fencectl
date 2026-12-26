package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestHostResponseContracts(t *testing.T) {
	const safe = `{"command":"git status"}`
	const sensitive = "event-fragment-kept-private"
	const bad = `{"tool_name":"Bash","tool_input":{"command":"mkdir event-fragment-kept-private"}}`
	for _, tc := range []struct {
		host                string
		blocked             int
		wantAllow, wantDeny string
	}{
		{"cursor", 0, `"permission":"allow"`, `"permission":"deny"`},
		{"antigravity", 0, `"decision":"allow"`, `"decision":"deny"`},
		{"claude", 0, "", `"permissionDecision":"deny"`},
		{"codex", 2, "", ""}, {"gemini", 2, "{}", ""},
		{"pi", 0, `"block":false`, `"block":true`},
		{"", 2, `"action":"allow"`, `"action":"deny"`},
	} {
		for _, shadow := range []bool{false, true} {
			cfg := policy.DefaultConfig()
			cfg.Role = "readonly"
			if shadow {
				cfg.Mode = "shadow"
			}
			engine, err := policy.NewEngine(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range []string{safe, bad} {
				var out, diag bytes.Buffer
				code := Handle(tc.host, strings.NewReader(input), &out, &diag, engine, nil)
				want, rc := tc.wantAllow, 0
				if input == bad && !shadow {
					want, rc = tc.wantDeny, tc.blocked
				}
				if code != rc || (want == "" && out.Len() != 0) || (want != "" && (!json.Valid(out.Bytes()) || !strings.Contains(out.String(), want))) || strings.Contains(out.String()+diag.String(), sensitive) {
					t.Errorf("host=%q shadow=%t safe=%t status=%d output=%s", tc.host, shadow, input == safe, code, out.String())
				}
				if shadow && input == bad && !strings.Contains(diag.String(), "SHADOW") {
					t.Error("missing observation")
				}
			}
		}
	}
}

func TestPlatformEventsAndMalformedAliases(t *testing.T) {
	for _, tc := range []struct{ host, raw, tool string }{
		{"antigravity", `{"conversationId":"local","toolCall":{"name":"run_command","args":{"CommandLine":"echo hi"}}}`, "run_command"},
		{"cursor", `{"conversation_id":"local","command":"echo hi"}`, "bash"},
	} {
		ev, err := decodeEvent([]byte(tc.raw), tc.host)
		if err != nil || ev.name != tc.tool || ev.session != "local" {
			t.Fatal(tc.host)
		}
	}
	for _, raw := range []string{`{"tool":"a","tool_name":"b"}`, `{"tool":"a","input":{},"arguments":{}}`, `{"tool":"a","session_id":1}`, `{"command":"echo","arguments":{}}`, `{"toolCall":{}}`, `{"toolCall":false}`, `{"toolCall":{"name":"x","args":{}},"tool":"x"}`, `{"tool":"unknown"}`} {
		if _, e := decodeEvent([]byte(raw), "antigravity"); e == nil {
			t.Error("accepted ambiguous envelope")
		}
	}
	for _, host := range []string{"pi", "claude"} {
		if _, e := decodeEvent([]byte(`{"tool":"write"}`), host); e == nil {
			t.Error("accepted missing path")
		}
	}
	var out, diag bytes.Buffer
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, input := range []string{strings.Repeat(" ", 8<<20+1), `{"tool":"bash"}`, `{"tool":"bash","input":{"command":"echo first","cmd":"echo second"}}`, `{"tool":"apply_patch","arguments":{}}`} {
		out.Reset()
		diag.Reset()
		if code := Handle("codex", strings.NewReader(input), &out, &diag, eng, audit.Open(path)); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "hook/invalid-event") {
			t.Error("invalid event not blocked")
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "echo first") || !bytes.Contains(raw, []byte("hook:codex:invalid")) {
		t.Fatal("invalid event receipt")
	}
	if code := Handle("codex", strings.NewReader(`{"command":"echo ok"}`), &out, &diag, nil, nil); code != 2 {
		t.Fatal("proceeded without engine")
	}
	if code := Handle("codex", strings.NewReader(`{"tool":"bash","arguments":{"COMMAND":"echo hi"}}`), &out, &diag, eng, nil); code != 0 {
		t.Fatal("case-insensitive alias")
	}
}

func TestPatchPathsIncludeBothSides(t *testing.T) {
	raw := "--- a/notes.txt\t2024-01-01\n+++ b/new notes.txt\t2024-01-02\n--- a/retired.txt\n+++ /dev/null\n*** Update File: moved.txt\n*** Move to: new.txt\n*** Add File: new.txt\n"
	if paths := extractApplyPatchPaths(raw); !slices.Equal(paths, []string{"notes.txt", "new notes.txt", "retired.txt", "moved.txt", "new.txt"}) {
		t.Errorf("paths %v", paths)
	}
	e, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	if d, paths := evaluateApplyPatch(e, "apply_diff", map[string]any{"text": "+++ b/file.txt", "version": 1}, false); d.Action != policy.ActionAllow || len(paths) != 1 {
		t.Fatal("could not evaluate alternate patch format")
	}
	if _, _, touched, source := classifyHookAction("read", "", map[string]any{"paths": []any{"readme", map[string]any{"path": ".env"}}}, policy.Decision{}); !touched || source != "sensitive-path" {
		t.Fatal("missing nested marker")
	}
	d := policy.Decision{Action: policy.ActionDeny}
	for _, id := range []string{"aa", "bb", "cc", "dd", "ee", "ff", "gg"} {
		d.Findings = append(d.Findings, policy.Finding{RuleID: id})
	}
	if strings.Contains(decisionReason(d), "gg") {
		t.Fatal("reason not bounded")
	}
}
