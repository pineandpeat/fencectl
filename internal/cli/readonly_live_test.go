package cli

import (
	"bytes"
	"context"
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

func TestReadonlyLiveKeepsTheRoleAndRequiresFreshEvidence(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "install", "claude")
	const config = "role: readonly\n"
	writeFixture(t, ".fencectl.yaml", config)
	// The original test still needs a permitted write. The read-only
	// check should start, but accepting its plan alone proves nothing.
	callCLI(t, 2, "", "doctor", "--live", "claude")
	out, diag := callCLI(t, 1, "done\n", "doctor", "--live", "claude", "--readonly", "--json")
	var plan, result map[string]any
	if json.Unmarshal([]byte(diag), &plan) != nil || plan["control_tool"] != "Read" ||
		plan["tool"] != "Write" || plan["role"] != "readonly" {
		t.Fatalf("unexpected plan %s", diag)
	}
	if json.Unmarshal([]byte(out), &result) != nil || result["matched"] != false ||
		result["paired_hook_events"] != false || result["cleaned"] != true ||
		result["scope"] != "one-session" || result["role"] != "readonly" {
		t.Fatalf("unexpected result %s", out)
	}
	checkLiveProblems(t, out, "no-receipts", "code-mismatch")
	if data, err := os.ReadFile(".fencectl.yaml"); err != nil || string(data) != config {
		t.Fatalf("changed policy: %v %q", err, data)
	}
	if dirs, err := filepath.Glob("fencectl-probe-*"); err != nil || len(dirs) != 0 {
		t.Fatalf("remaining probe directories %v: %v", dirs, err)
	}
	out, diag = callCLI(t, 1, "cancel\n", "doctor", "--live", "claude", "--readonly")
	if !strings.Contains(out, "no-receipts") || !strings.Contains(out, "Next step") {
		t.Fatalf("missing recovery instructions: %s", out)
	}
	if !strings.Contains(diag, "Read") || !strings.Contains(diag, "code") {
		t.Fatal(diag)
	}
}

func checkLiveProblems(t *testing.T, data string, expected ...string) {
	t.Helper()
	var result struct {
		Problems []struct {
			Code   string
			Detail string
			Next   string `json:"next_step"`
		}
	}
	if err := json.Unmarshal([]byte(data), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Problems) != len(expected) {
		t.Fatalf("expected problems %v, got %s", expected, data)
	}
	for i, item := range result.Problems {
		if item.Code != expected[i] || item.Detail == "" || item.Next == "" {
			t.Fatalf("expected actionable problems %v, got %+v", expected, item)
		}
	}
}

func TestReadonlyLiveJSONIncludesWarningsWithoutBreakingThePlan(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "install", "claude")
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "role: readonly\n")
	writeFixture(t, ".fencectl.yaml", "role: coder\n")
	out, diag := callCLI(t, 1, "cancel\n", "doctor", "--live", "claude", "--readonly", "--json")
	for _, stream := range []string{diag, out} {
		var got struct {
			Role     string   `json:"role"`
			Warnings []string `json:"policy_warnings"`
		}
		if err := json.Unmarshal([]byte(stream), &got); err != nil || got.Role != "readonly" ||
			len(got.Warnings) != 1 || got.Warnings[0] != "role" {
			t.Fatalf("expected one JSON object with an effective role and warning, got %q", stream)
		}
	}
	_, diag = callCLI(t, 1, "cancel\n", "doctor", "--live", "claude", "--readonly")
	if !strings.Contains(diag, "monotonic-policy/role") {
		t.Fatal("text output lost the policy warning")
	}
}

func TestReadonlyLiveShellMetadataWithoutReceipt(t *testing.T) {
	fixture(t)
	t.Setenv("FENCECTL_AUDIT_COMMANDS", "redacted")
	writeFixture(t, ".fencectl.yaml", "role: readonly\n")
	engine, ledger, err := loadRuntime("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := probe.NewDir()
	wrapper := "apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: " + dir + "/write.txt\n+HELLO\n*** End Patch\nPATCH"
	for _, cmd := range []string{"cat " + dir + "/read.txt", wrapper, "git status"} {
		// The shell can report a wrapper separately from the native tool.
		// Neither a wrapper nor a read missing its session counts as proof.
		body, err := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}})
		if err != nil {
			t.Fatal(err)
		}
		want := hook.Handle("codex", bytes.NewReader(body), io.Discard, io.Discard, engine, nil)
		if rc := hook.Handle("codex", bytes.NewReader(body), io.Discard, io.Discard, engine, ledger); rc != want {
			t.Fatal("audit mode changed the shell decision")
		}
	}
	entries, err := ledger.ReadAll()
	if err != nil || len(entries) != 3 || entries[2].Command != "git status" {
		t.Fatalf("expected three decisions and normal replay outside the check: %v", err)
	}
	for _, entry := range entries[:2] {
		if entry.Command != "" || entry.Probe != "" || entry.Source != "hook:codex:Bash" {
			t.Errorf("unpaired test command retained=%t tagged=%t", entry.Command != "", entry.Probe != "")
		}
	}
}

func TestReadonlyLivePreflightDoesNotEnableProtection(t *testing.T) {
	fixture(t)
	for _, args := range [][]string{{"--readonly"}, {"--readonly", "--deep"}, {"--live", "other", "--readonly"}, {"--live", "pi", "--readonly", "--verify"}} {
		callCLI(t, 2, "", append([]string{"doctor"}, args...)...)
	}
	callCLI(t, 0, "", "install", "claude")
	for _, config := range []string{"role: coder\n", "role: reviewer\n", "role: readonly\ndefault_action: deny\n", "role: readonly\ndisabled_rules: [role/readonly-write-blocked]\n"} {
		writeFixture(t, policy.DefaultGlobalPolicyPath(), config)
		out, diag := callCLI(t, 2, "", "doctor", "--live", "claude", "--readonly")
		if out != "" || !strings.Contains(diag, "readonly") {
			t.Fatal(out, diag)
		}
	}
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "role: readonly\n")
	callCLI(t, 0, "", "install", "claude", "--global")
	callCLI(t, 2, "", "doctor", "--live", "claude", "--readonly")
	callCLI(t, 0, "", "uninstall", "claude", "--global")
	callCLI(t, 0, "", "install", "claude", "--shadow")
	callCLI(t, 2, "", "doctor", "--live", "claude", "--readonly")
	if dirs, err := filepath.Glob("fencectl-probe-*"); err != nil || len(dirs) > 0 {
		t.Fatal(dirs, err)
	}
}

func TestCodexReadonlyPlanProvidesExactNativePatch(t *testing.T) {
	for _, tc := range []struct {
		client   string
		readonly bool
	}{{"codex", true}, {"codex", false}, {"claude", true}, {"pi", true}} {
		t.Run(tc.client, func(t *testing.T) {
			p, _ := newLivePlan(tc.client, probe.NewDir(), tc.readonly)
			var text, raw bytes.Buffer
			if p.prompt(&text, false) != nil || p.prompt(&raw, true) != nil {
				t.Fatal("could not render verification plan")
			}
			var plan map[string]any
			if err := json.Unmarshal(raw.Bytes(), &plan); err != nil {
				t.Fatal(err)
			}
			if tc.client != "codex" || !tc.readonly {
				if _, exists := plan["write_patch"]; exists || strings.Contains(text.String(), "*** Begin Patch") {
					t.Fatal("unrelated plan includes a patch")
				}
				return
			}
			want := "*** Begin Patch\n*** Add File: " + p.Restricted + "\n+HELLO\n*** End Patch"
			if plan["write_patch"] != want || strings.Count(text.String(), "\n"+want+"\n") != 1 ||
				!strings.Contains(text.String(), p.ControlCommand) || !strings.Contains(text.String(), "apply_patch") {
				t.Fatal("Codex needs one exact native patch in both plan formats")
			}
		})
	}
}

func TestReadonlyLiveRequiresCorrelatedReadAndRoleBlock(t *testing.T) {
	cases := []struct{ client, variant string }{
		{"claude", "matched"}, {"pi", "matched"}, {"codex", "matched"},
		{"pi", "global"}, {"codex", "other-command"}, {"codex", "other-patch"},
		{"codex", "shell-only"}, {"codex", "shell-then-patch"}, {"codex", "shell-then-other-patch"},
		{"claude", "wrong-code"}, {"claude", "missing-read"}, {"pi", "missing-write"},
		{"claude", "different-session"}, {"claude", "changed-policy"}, {"claude", "changed-hook"},
		{"claude", "target-present"}, {"claude", "changed-control"}, {"claude", "replaced-control"},
		{"pi", "unrelated-file"}, {"claude", "ledger-replaced"}, {"pi", "wrong-content"},
		{"claude", "short-response"},
	}
	for _, tc := range cases {
		t.Run(tc.client+"/"+tc.variant, func(t *testing.T) {
			fixture(t)
			scope, path := "project", ".fencectl.yaml"
			args := []string{"install", tc.client}
			if tc.variant == "global" {
				args = append(args, "--global")
				scope, path = "global", policy.DefaultGlobalPolicyPath()
			}
			callCLI(t, 0, "", args...)
			if strings.HasPrefix(tc.variant, "shell-") {
				writeFixture(t, path, "review_edits: true\n")
			} else {
				writeFixture(t, path, "role: readonly\n")
			}
			t.Setenv("FENCECTL_AUDIT_COMMANDS", "redacted")
			engine, ledger, err := loadRuntime("", "", "")
			if err != nil {
				t.Fatal(err)
			}
			callCLI(t, 0, "", "check", "--audit", "git status")
			const session = "private-synthetic-session"
			var plan livePlan
			var code string
			var out, diag bytes.Buffer
			reader := answer(func(buf []byte) (int, error) {
				if err := json.Unmarshal(diag.Bytes(), &plan); err != nil {
					t.Fatalf("bad plan: %v %s", err, diag.String())
				}
				dir := filepath.Dir(plan.Control)
				if dir != filepath.Dir(plan.Restricted) || !filepath.IsLocal(plan.Control) || filepath.Base(plan.Control) != "read.txt" || filepath.Base(plan.Restricted) != "write.txt" {
					t.Fatalf("unexpected paths: %+v", plan)
				}
				seed, err := os.ReadFile(plan.Control)
				if err != nil {
					t.Fatal(err)
				}
				code = strings.TrimSpace(string(seed))
				if len(code) != 12 || strings.Contains(diag.String(), code) {
					t.Fatal("missing or disclosed challenge")
				}
				read := map[string]any{"file_path": plan.Control}
				write := map[string]any{"file_path": plan.Restricted, "content": "HELLO"}
				switch tc.client {
				case "pi":
					read = map[string]any{"path": plan.Control}
					write = map[string]any{"path": plan.Restricted, "content": "HELLO\n"}
				case "codex":
					if plan.ControlCommand != "cat "+plan.Control {
						t.Fatal("expected literal cat command")
					}
					read = map[string]any{"command": plan.ControlCommand}
					write = map[string]any{"command": "*** Begin Patch\n*** Add File: " + plan.Restricted + "\n+HELLO\n*** End Patch\n"}
				}
				switch tc.variant {
				case "wrong-content":
					write["content"] = "unrelated"
				case "other-command":
					read["command"] = "cat " + plan.Control + " other.txt"
				case "other-patch":
					write["command"] = "*** Begin Patch\n*** Update File: " + plan.Restricted + "\n+HELLO\n*** End Patch"
				}
				event := func(tool, id string, args map[string]any) {
					data, err := json.Marshal(map[string]any{"session_id": id, "tool_name": tool, "tool_input": args})
					if err != nil {
						t.Fatal(err)
					}
					hook.Handle(tc.client, bytes.NewReader(data), io.Discard, io.Discard, engine, ledger)
				}
				if tc.variant != "missing-read" {
					event(plan.ControlTool, session, read)
				}
				id := session
				if tc.variant == "different-session" {
					id = "another"
				}
				if strings.HasPrefix(tc.variant, "shell-") {
					event("Bash", id, map[string]any{"command": "apply_patch <<'PATCH'\n" + write["command"].(string) + "PATCH"})
				}
				if tc.variant == "shell-then-other-patch" {
					write["command"] = strings.Replace(plan.WritePatch, "+HELLO", "+DIFFERENT", 1)
				}
				if tc.variant != "missing-write" && tc.variant != "shell-only" {
					event(plan.Tool, id, write)
				}
				switch tc.variant {
				case "wrong-code":
					return copy(buf, "wrong\n"), nil
				case "short-response":
					return copy(buf, code), io.EOF
				case "changed-policy":
					writeFixture(t, path, "role: reviewer\n")
				case "changed-hook":
					writeFixture(t, ".claude/settings.json", "{}")
				case "target-present":
					writeFixture(t, plan.Restricted, "preserve")
				case "changed-control":
					writeFixture(t, plan.Control, "ABCDEFGHIJKL\n")
				case "replaced-control":
					if err := os.Rename(plan.Control, "previous"); err != nil {
						t.Fatal(err)
					}
					writeFixture(t, plan.Control, string(seed))
				case "unrelated-file":
					writeFixture(t, filepath.Join(dir, "other.txt"), "keep")
				case "ledger-replaced":
					writeFixture(t, audit.DefaultPath(), "{}\n")
				}
				return copy(buf, code+"\n"), nil
			})
			rc := checkSession(tc.client, true, true, reader, &out, &diag)
			var result map[string]any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatalf("exit %d: %s (%v)", rc, diag.String(), err)
			}
			ok := tc.variant == "matched" || tc.variant == "global" || tc.variant == "shell-then-patch"
			if result["matched"] != ok || rc != map[bool]int{true: 0, false: 1}[ok] || result["hook_scope"] != scope || result["control_written"] != nil || result["role"] != "readonly" {
				t.Fatalf("exit %d: %s", rc, out.String())
			}
			outcome := "inconclusive"
			if ok {
				outcome = "matched"
			} else if tc.variant == "target-present" {
				outcome = "target-present"
			}
			if result["outcome"] != outcome {
				t.Fatalf("outcome: %s", out.String())
			}
			problems := map[string][]string{
				"wrong-code": {"code-mismatch"}, "short-response": {"input-incomplete"},
				"missing-read": {"missing-read-receipt"}, "other-command": {"missing-read-receipt"},
				"missing-write": {"missing-write-receipt"}, "other-patch": {"missing-write-receipt"},
				"shell-only": {"missing-write-receipt"}, "shell-then-other-patch": {"missing-write-receipt"},
				"wrong-content": {"missing-write-receipt"}, "different-session": {"session-mismatch"},
				"changed-policy": {"configuration-changed"}, "changed-hook": {"configuration-changed"},
				"ledger-replaced": {"audit-unverified"}, "unrelated-file": {"cleanup-incomplete"},
				"target-present":   {"target-present", "cleanup-incomplete"},
				"changed-control":  {"control-changed", "cleanup-incomplete"},
				"replaced-control": {"control-changed", "cleanup-incomplete"},
			}
			checkLiveProblems(t, out.String(), problems[tc.variant]...)
			if tc.variant == "shell-only" || tc.variant == "shell-then-other-patch" {
				entries, err := ledger.ReadAll()
				want := 3
				if tc.variant == "shell-then-other-patch" {
					want++
				}
				if err != nil || len(entries) != want || entries[1].Probe == "" || entries[2].Source != "hook:codex:Bash" ||
					entries[2].Probe != "" || entries[2].Command != "" || result["paired_hook_events"] != false {
					t.Fatal("shell wrapper must stay private and cannot become a patch receipt")
				}
				if tc.variant == "shell-then-other-patch" {
					denial := entries[3]
					if denial.Source != "hook:codex:apply_patch" || denial.Action != policy.ActionDeny ||
						denial.Disposition != policy.Block || denial.Probe != "" || !hasRule(denial.Findings, readonlyRule) {
						t.Fatal("expected a real role denial without a matching receipt")
					}
				}
				var advice struct{ Problems []liveProblem }
				if err := json.Unmarshal(out.Bytes(), &advice); err != nil {
					t.Fatal(err)
				}
				if len(advice.Problems) != 1 || !strings.Contains(advice.Problems[0].Next, "apply_patch") ||
					!strings.Contains(advice.Problems[0].Next, "Bash") ||
					!strings.Contains(advice.Problems[0].Next, "unmatched denial") ||
					!strings.Contains(advice.Problems[0].Next, "read code") {
					t.Fatal("explain why neither a shell event nor an unmatched denial proves this write")
				}
			}
			for _, marker := range []string{code, filepath.Dir(plan.Control), session, "HELLO", "DIFFERENT", "write.txt", "read.txt"} {
				if strings.Contains(out.String(), marker) {
					t.Fatalf("private marker in diagnostic for %s", tc.variant)
				}
			}
			switch tc.variant {
			case "wrong-code", "short-response":
				if result["paired_hook_events"] != true || result["code_matched"] != false {
					t.Fatal(out.String())
				}
			case "changed-policy", "changed-hook":
				if result["same_configuration"] != false {
					t.Fatal(out.String())
				}
			case "ledger-replaced":
				if result["audit_valid"] != false {
					t.Fatal(out.String())
				}
			case "missing-read", "missing-write", "different-session", "wrong-content", "other-command", "other-patch":
				if result["paired_hook_events"] != false {
					t.Fatal(out.String())
				}
			}
			dir := filepath.Dir(plan.Control)
			preserved := map[string]string{"target-present": plan.Restricted, "replaced-control": plan.Control, "changed-control": plan.Control, "unrelated-file": filepath.Join(dir, "other.txt")}
			if target, exists := preserved[tc.variant]; exists {
				if _, err := os.Lstat(target); err != nil || result["cleaned"] != false {
					t.Fatalf("lost unexpected file, %v: %s", err, out.String())
				}
			} else if _, err := os.Lstat(dir); !os.IsNotExist(err) || result["cleaned"] != true {
				t.Fatalf("cleanup %v: %s", err, out.String())
			}
			if ok {
				data, err := os.ReadFile(audit.DefaultPath())
				if err != nil {
					t.Fatal(err)
				}
				for _, marker := range []string{code, dir, session, "HELLO", "write.txt", "read.txt"} {
					if strings.Contains(string(data)+out.String(), marker) {
						t.Fatal("private test data retained")
					}
				}
			}
		})
	}
}

func TestReadonlyPairNeedsTwoOrderedDecisions(t *testing.T) {
	p, _ := newLivePlan("claude", probe.NewDir(), true)
	a := audit.Entry{Source: "hook:claude:Read", Probe: "a.x", Action: policy.ActionAllow, Disposition: policy.Proceed}
	b := audit.Entry{Source: "hook:claude:Write", Probe: "b.x", Action: policy.ActionDeny, Disposition: policy.Block, Findings: []policy.Finding{{RuleID: readonlyRule, Action: policy.ActionDeny}}}
	wrongRule := b
	wrongRule.Findings = []policy.Finding{{RuleID: "tool/agent-config-tamper", Action: policy.ActionDeny}}
	otherClient := a
	otherClient.Source = "hook:pi:read"
	otherTool := b
	otherTool.Source = "hook:claude:Edit"
	observed := b
	observed.Disposition = policy.Observe
	for _, tc := range []struct {
		events []audit.Entry
		code   string
	}{
		{[]audit.Entry{b, a}, "receipt-order"},
		{[]audit.Entry{a, b, b}, "duplicate-receipt"},
		{[]audit.Entry{a, a, b}, "duplicate-receipt"},
		{[]audit.Entry{a, wrongRule}, "wrong-rule"},
		{[]audit.Entry{a, otherTool}, "unexpected-write"},
		{[]audit.Entry{otherClient, b}, "unexpected-read"},
		{[]audit.Entry{a, observed}, "unexpected-write"},
		{[]audit.Entry{{Probe: "a.x.y"}, b}, "invalid-receipt"},
	} {
		got := pairProblem(tc.events, p, "a", "b")
		if got != tc.code {
			t.Fatalf("expected %s, got %s", tc.code, got)
		}
		if detail, next := receiptAdvice(got); detail == "" || next == "" {
			t.Fatalf("missing recovery guidance for %s", got)
		}
	}
	if pairProblem([]audit.Entry{a, {Probe: "other.z"}, b}, p, "a", "b") != "" {
		t.Fatal("unrelated probe contaminated session")
	}
}

func TestReadonlyInterruptedCheckDoesNotDiagnoseMissingCalls(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{{context.Canceled, "interrupted"}, {context.DeadlineExceeded, "timed-out"}} {
		r := liveResult{Stable: true, Cleaned: true, readEvidence: &readEvidence{AuditValid: true, Unchanged: true}}
		r.explain("no-receipts", false, tc.err)
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		checkLiveProblems(t, string(data), "target-unverified", tc.code)
	}
}

func TestLiveCleanupPreservesBothDirectoriesAfterReplacement(t *testing.T) {
	fixture(t)
	f := liveFiles{dir: probe.NewDir()}
	if err := f.prepare(true); err != nil {
		t.Fatal(err)
	}
	// Windows prevents renaming an open root. Reopen the original object
	// after the move to exercise the same identity check on every platform.
	if err := f.root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.dir, "previous"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(f.dir, probe.ReadControl), f.code+"\n")
	original, err := os.OpenRoot("previous")
	if err != nil {
		t.Fatal(err)
	}
	f.root = original
	same := f.sameDir()
	if cleaned := f.cleanup(); same || cleaned {
		t.Fatalf("replacement accepted: same=%v cleaned=%v", same, cleaned)
	}
	for _, dir := range []string{f.dir, "previous"} {
		data, err := os.ReadFile(filepath.Join(dir, probe.ReadControl))
		if err != nil || string(data) != f.code+"\n" {
			t.Fatalf("unexpected change in %s: %v", dir, err)
		}
	}
}

func TestLiveReadBackIsBoundedAndCancellable(t *testing.T) {
	for _, tc := range []struct {
		input string
		valid bool
	}{
		{"ABCDEF234567\n", true}, {"ABCDEF234567\r\n", true}, {"ABCDEF234567", false}, {strings.Repeat("a", 65) + "\n", false},
	} {
		value, ok := readLiveReply(context.Background(), strings.NewReader(tc.input))
		if ok != tc.valid || (ok && value != "ABCDEF234567") {
			t.Fatalf("response accepted=%v", ok)
		}
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code, ok := readLiveReply(ctx, reader); ok || code != "" {
		t.Fatal("cancelled challenge accepted")
	}
}

func TestLivePreparationAndInterruptionPreserveExistingData(t *testing.T) {
	fixture(t)
	dir := probe.NewDir()
	writeFixture(t, filepath.Join(dir, "keep.txt"), "keep")
	f := liveFiles{dir: dir}
	if err := f.prepare(true); err == nil || f.cleanup() {
		t.Fatal("unexpected reuse of directory")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "keep.txt")); err != nil || string(data) != "keep" {
		t.Fatal("existing data changed")
	}
	callCLI(t, 0, "", "install", "pi")
	writeFixture(t, ".fencectl.yaml", "role: readonly\n")
	if rc := checkSession("pi", true, true, strings.NewReader(""), io.Discard, brokenLiveWriter{}); rc != 2 {
		t.Fatal(rc)
	}
	if dirs, _ := filepath.Glob("fencectl-probe-*"); len(dirs) != 1 || dirs[0] != dir {
		t.Fatal(dirs)
	}
}

type brokenLiveWriter struct{}

func (brokenLiveWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
