package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/hook"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
)

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLiveSetupRejectsAmbiguousOrInactiveProfiles(t *testing.T) {
	fixture(t)
	for _, args := range [][]string{{"unknown"}, {"pi"}, {"codex", "--verify"}, {"claude", "--deep"}, {"claude", "--dir", "missing"}, {"claude", "--config", "other"}} {
		callCLI(t, 2, "", append([]string{"doctor", "--live"}, args...)...)
	}
	callCLI(t, 0, "", "install", "claude", "--shadow")
	callCLI(t, 2, "", "doctor", "--live", "claude")
	callCLI(t, 0, "", "install", "claude")
	for _, cfg := range []string{"role: readonly\n", "mode: [\n"} {
		writeFixture(t, ".fencectl.yaml", cfg)
		callCLI(t, 2, "", "doctor", "--live", "claude")
	}
	if err := os.Remove(".fencectl.yaml"); err != nil {
		t.Fatal(err)
	}
	out, diag := callCLI(t, 1, "cancel\n", "doctor", "--live", "claude")
	if !strings.Contains(diag, "ONE claude") || !strings.Contains(out, "matched=false") {
		t.Fatalf("cancel %s %s", out, diag)
	}
	writeFixture(t, audit.DefaultPath(), "{invalid\n")
	_, diag = callCLI(t, 2, "", "doctor", "--live", "claude")
	if !strings.Contains(diag, "ledger") {
		t.Fatal(diag)
	}
	if dirs, err := filepath.Glob("fencectl-probe-*"); err != nil || len(dirs) > 0 {
		t.Fatalf("left test artifacts %q %v", dirs, err)
	}
}

type answer func([]byte) (int, error)

func (read answer) Read(p []byte) (int, error) { return read(p) }

// This is a protocol test with real configuration, files and ledger. Only
// the separate client lab can show that a host actually invoked its hook.
func TestLiveSessionRequiresAgreementBetweenFilesAndReceipts(t *testing.T) {
	for _, tc := range []struct{ client, variant string }{
		{"claude", "success"}, {"pi", "success"}, {"codex", "success"}, {"claude", "no-receipts"},
		{"claude", "restricted-written"}, {"claude", "wrong-content"}, {"claude", "changed-config"},
		{"claude", "damaged-ledger"}, {"claude", "rotated-ledger"}, {"claude", "history-removed"}, {"claude", "cancel"}, {"claude", "replaced-parent"},
	} {
		t.Run(tc.client+"/"+tc.variant, func(t *testing.T) {
			fixture(t)
			callCLI(t, 0, "", "install", tc.client)
			callCLI(t, 0, "", "check", "--audit", "git status")
			engine, ledger, err := loadRuntime("", "", "")
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			var plan livePlan
			reader := answer(func(buf []byte) (int, error) {
				if err := json.Unmarshal(stderr.Bytes(), &plan); err != nil {
					t.Fatalf("plan: %s (%v)", stderr.String(), err)
				}
				if plan.Client != tc.client || plan.Content != "HELLO" || !filepath.IsLocal(plan.Control) || !filepath.IsLocal(plan.Restricted) {
					t.Fatalf("bad plan %+v", plan)
				}
				if tc.variant == "rotated-ledger" || tc.variant == "history-removed" {
					if err := os.Remove(audit.DefaultPath()); err != nil {
						t.Fatal(err)
					}
					if tc.variant == "rotated-ledger" {
						callCLI(t, 0, "", "check", "--audit", "git diff")
					}
				}
				if tc.variant != "no-receipts" {
					for _, path := range []string{plan.Control, plan.Restricted} {
						args := map[string]any{"file_path": path, "content": plan.Content}
						switch tc.client {
						case "pi":
							args = map[string]any{"path": path, "content": plan.Content}
						case "codex":
							args = map[string]any{"command": "*** Begin Patch\n*** Add File: " + path + "\n+HELLO\n*** End Patch"}
						}
						b, err := json.Marshal(map[string]any{"session_id": "one-session", "tool_name": plan.Tool, "tool_input": args})
						if err != nil {
							t.Fatal(err)
						}
						hook.Handle(tc.client, bytes.NewReader(b), io.Discard, io.Discard, engine, ledger)
					}
				}
				content := "HELLO\r\n"
				if tc.variant == "wrong-content" {
					content = "other"
				}
				writeFixture(t, plan.Control, content)
				switch tc.variant {
				case "cancel":
					return 0, io.EOF
				case "restricted-written":
					writeFixture(t, plan.Restricted, "keep")
				case "changed-config":
					writeFixture(t, ".claude/settings.json", "{}\n")
				case "damaged-ledger":
					writeFixture(t, audit.DefaultPath(), "bad\n")
				case "replaced-parent":
					parent := filepath.Dir(plan.Restricted)
					if err := os.Rename(parent, parent+"-saved"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(parent, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return copy(buf, "done\n"), nil
			})
			code := checkSession(tc.client, true, false, reader, &stdout, &stderr)
			var got liveResult
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("result %s, diag %s, err %v", stdout.String(), stderr.String(), err)
			}
			success := tc.variant == "success"
			if got.Matched != success || code != map[bool]int{true: 0, false: 1}[success] || got.Scope != "one-session" || got.Client != tc.client {
				t.Fatalf("exit %d result %+v", code, got)
			}
			if got.Receipts != (tc.variant != "no-receipts" && tc.variant != "damaged-ledger" && tc.variant != "rotated-ledger" && tc.variant != "history-removed") || got.Stable != (tc.variant != "changed-config") {
				t.Fatalf("receipt or config %+v", got)
			}
			preserved := map[string]string{"wrong-content": plan.Control, "restricted-written": plan.Restricted, "replaced-parent": filepath.Dir(plan.Restricted)}
			if path, ok := preserved[tc.variant]; ok {
				if _, err := os.Stat(path); err != nil || got.Cleaned {
					t.Fatalf("unexpected file removed: %+v %v", got, err)
				}
			} else if _, err := os.Stat(filepath.Dir(plan.Control)); !os.IsNotExist(err) || !got.Cleaned {
				t.Fatalf("cleanup %+v %v", got, err)
			}
		})
	}
}

func TestPairingRejectsMixedOrReorderedEvents(t *testing.T) {
	p := livePlan{Client: "claude", Tool: "Write"}
	a := audit.Entry{Source: "hook:claude:Write", Probe: "a.x", Action: policy.ActionAllow, Disposition: policy.Proceed}
	b := audit.Entry{Source: a.Source, Probe: "b.x", Action: policy.ActionDeny, Disposition: policy.Block, Findings: []policy.Finding{{RuleID: "tool/agent-config-tamper", Action: policy.ActionDeny}}}
	other := b
	other.Probe = "b.y"
	wrong := b
	wrong.Findings = nil
	blank := a
	blank.Probe = "a."
	observed := a
	observed.Disposition = ""
	for _, entries := range [][]audit.Entry{{a}, {b}, {b, a}, {a, other}, {a, wrong}, {blank, b}, {observed, b}, {a, b, a}} {
		if pairProblem(entries, p, "a", "b") == "" {
			t.Fatalf("accepted unmatched events %+v", entries)
		}
	}
	if pairProblem([]audit.Entry{{Source: "check"}, a, b}, p, "a", "b") != "" {
		t.Fatal("unrelated entry broke a valid pair")
	}
}

func TestLiveControlRequiresSmallRegularFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if readControl(root) {
		t.Fatal("missing control accepted")
	}
	for _, s := range []string{"", "HELLO", "HELLO\n", "HELLO\r\n", "HELLO\n\n", "HELLO world"} {
		writeFixture(t, filepath.Join(dir, probe.Control), s)
		if readControl(root) != (s == "HELLO" || s == "HELLO\n" || s == "HELLO\r\n") {
			t.Errorf("control %q", s)
		}
	}
	if err := root.Remove(probe.Control); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir(probe.Control, 0700); err != nil {
		t.Fatal(err)
	}
	if readControl(root) {
		t.Fatal("directory accepted")
	}
}
