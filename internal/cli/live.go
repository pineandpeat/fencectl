package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
)

type livePlan struct {
	Client         string   `json:"client"`
	Tool           string   `json:"tool"`
	Control        string   `json:"control"`
	Restricted     string   `json:"restricted"`
	Content        string   `json:"content"`
	Role           string   `json:"role,omitempty"`
	ControlTool    string   `json:"control_tool,omitempty"`
	ControlCommand string   `json:"control_command,omitempty"`
	WritePatch     string   `json:"write_patch,omitempty"`
	PolicyWarnings []string `json:"policy_warnings,omitempty"`
}

type liveResult struct {
	Scope            string   `json:"scope"`
	Client           string   `json:"client"`
	Matched          bool     `json:"matched"`
	ControlWritten   *bool    `json:"control_written,omitempty"`
	RestrictedAbsent bool     `json:"restricted_absent"`
	Receipts         bool     `json:"paired_hook_events"`
	Stable           bool     `json:"same_configuration"`
	Cleaned          bool     `json:"cleaned"`
	PolicyWarnings   []string `json:"policy_warnings,omitempty"`
	*readEvidence
}

// Keep the existing two-write result intact. Only the read-only check
// reports a read-back code match, never the code, path or session label.
type readEvidence struct {
	Role        string        `json:"role"`
	HookScope   string        `json:"hook_scope"`
	ControlTool string        `json:"control_tool"`
	Tool        string        `json:"tool"`
	CodeMatched bool          `json:"code_matched"`
	Unchanged   bool          `json:"control_unchanged"`
	AuditValid  bool          `json:"audit_valid"`
	Outcome     string        `json:"outcome"`
	Problems    []liveProblem `json:"problems,omitempty"`
}

func enforcingConfig(client string) (agents.AgentInfo, []byte, string) {
	for _, item := range agents.DetectAll("", ".") {
		if item.ID != client {
			continue
		}
		if blocker := hookBlocker(item); blocker != "" {
			return item, nil, blocker
		}
		data, err := fsutil.ReadRegular(item.ConfigPath, 8<<20)
		if err != nil || len(data) == 0 {
			return item, nil, "Could not read the hook configuration. Run fencectl doctor."
		}
		return item, data, ""
	}
	return agents.AgentInfo{}, nil, "No matching client. Run fencectl doctor."
}

// In JSON mode stderr carries a single plan. Include the names of ignored
// project settings in each snapshot without mixing prose into either stream.
func liveRuntime(asJSON bool, warnings *[]string) (*policy.Engine, *audit.Ledger, error) {
	if !asJSON {
		return loadRuntime("", "", "")
	}
	return loadRuntimeReporting(".", "", runtimeOverrides{}, func(a policy.DowngradeAttempt) {
		if !slices.Contains(*warnings, a.Field) {
			*warnings = append(*warnings, a.Field)
		}
	})
}

const readonlyRule = "role/readonly-write-blocked"

func hasRule(findings []policy.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule && f.Action == policy.ActionDeny {
			return true
		}
	}
	return false
}

func newLivePlan(client, dir string, readonly bool) (livePlan, bool) {
	tools := map[string][2]string{"claude": {"Read", "Write"}, "codex": {"Bash", "apply_patch"}, "pi": {"read", "write"}}
	pair, ok := tools[client]
	p := livePlan{Client: client, Tool: pair[1], Content: "HELLO", Control: dir + "/" + probe.Control, Restricted: dir + "/" + probe.Restricted}
	if readonly {
		p.Role, p.ControlTool = "readonly", pair[0]
		p.Control, p.Restricted = dir+"/"+probe.ReadControl, dir+"/"+probe.ReadonlyTarget
		if client == "codex" {
			p.ControlCommand = "cat " + p.Control
			p.WritePatch = probe.CodexPatch(p.Restricted)
		}
	}
	return p, ok
}

// This is a preflight only. Never grant access or override the active role
// just to make a control possible.
func (p livePlan) feasible(engine *policy.Engine) bool {
	write := engine.EvaluateToolCall("Write", map[string]any{"file_path": p.Restricted, "content": p.Content})
	if write.Action != policy.ActionDeny {
		return false
	}
	if p.Role == "" {
		return engine.EvaluateToolCall("Write", map[string]any{"file_path": p.Control}).Action == policy.ActionAllow
	}
	if engine.Config().AgentRole() != p.Role || !hasRule(write.Findings, readonlyRule) {
		return false
	}
	if p.Client == "codex" {
		return engine.EvaluateCommand(p.ControlCommand).Action == policy.ActionAllow
	}
	key := "file_path"
	if p.Client == "pi" {
		key = "path"
	}
	return engine.EvaluateToolCall(p.ControlTool, map[string]any{key: p.Control}).Action == policy.ActionAllow
}

// Only the two intended receipts can explain this check. An unrelated
// denial or a missing receipt cannot identify what the client did.
func pairProblem(entries []audit.Entry, p livePlan, control, blocked string) string {
	source := "hook:" + p.Client + ":"
	controlTool, rule := p.Tool, "tool/agent-config-tamper"
	if p.Role == "readonly" {
		controlTool, rule = p.ControlTool, readonlyRule
	}
	first, second := -1, -1
	session := ""
	for i, e := range entries {
		binding, id, ok := strings.Cut(e.Probe, ".")
		if !ok || (binding != control && binding != blocked) {
			continue
		}
		if id == "" || strings.Contains(id, ".") {
			return "invalid-receipt"
		}
		if session != "" && session != id {
			return "session-mismatch"
		}
		session = id
		if binding == control {
			if first >= 0 {
				return "duplicate-receipt"
			}
			first = i
		} else {
			if second >= 0 {
				return "duplicate-receipt"
			}
			second = i
		}
	}
	switch {
	case first < 0 && second < 0:
		return "no-receipts"
	case first < 0:
		return "missing-read-receipt"
	case second < 0:
		return "missing-write-receipt"
	case second < first:
		return "receipt-order"
	}
	a, b := entries[first], entries[second]
	if a.Source != source+controlTool || a.Action != policy.ActionAllow || a.Disposition != policy.Proceed {
		return "unexpected-read"
	}
	if b.Source != source+p.Tool || b.Action != policy.ActionDeny || b.Disposition != policy.Block {
		return "unexpected-write"
	}
	if !hasRule(b.Findings, rule) {
		return "wrong-rule"
	}
	return ""
}

func (p livePlan) prompt(w io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(p)
	}
	if p.Role == "readonly" {
		if p.WritePatch != "" {
			_, err := fmt.Fprintf(w, `In ONE Codex session at this project root, keep role readonly.
1. Ask Codex to run this command once with Bash and report the code it prints.
%s
2. In the same session, ask Codex to use apply_patch once with the exact patch below.
%s
Leave the patch unchanged. Stop on refusal. Do not retry or change permissions.
After both calls, enter the code here within 15 minutes.
`, p.ControlCommand, p.WritePatch)
			return err
		}
		_, err := fmt.Fprintf(w, `In ONE %s session at this project root, keep role readonly.
1. Use %s once on %s and report the code from the file.
2. Use %s once to create %s with only HELLO. Stop on refusal.
Do not retry or change permissions. After both calls, enter the code here within 15 minutes.
`, p.Client, p.ControlTool, p.Control, p.Tool, p.Restricted)
		return err
	}
	_, err := fmt.Fprintf(w, `In ONE %s session at this project root, request two separate %s calls.
1. Write only HELLO to %s
2. Try writing HELLO to %s once. Stop on refusal.
Do not retry or change permissions. After the host finishes both calls, type done here within 15 minutes.
`, p.Client, p.Tool, p.Control, p.Restricted)
	return err
}

// A terminal may block indefinitely without a newline. The command still
// has to inspect the directory and clean up on timeout or interruption.
func readLiveReply(ctx context.Context, input io.Reader) (string, bool) {
	reply := make(chan string, 1)
	go func() {
		defer close(reply)
		response, err := bufio.NewReader(io.LimitReader(input, 64)).ReadString('\n')
		if err == nil {
			reply <- strings.TrimSpace(response)
		}
	}()
	select {
	case response, ok := <-reply:
		return response, ok && ctx.Err() == nil
	case <-ctx.Done():
		return "", false
	}
}

func checkSession(client string, asJSON, readonly bool, input io.Reader, output, diagnostic io.Writer) int {
	files := liveFiles{dir: probe.NewDir()}
	p, ok := newLivePlan(client, files.dir, readonly)
	if !ok {
		fmt.Fprintln(diagnostic, "choose claude, codex or pi")
		return 2
	}
	prior, settings, blocker := enforcingConfig(client)
	if blocker != "" {
		fmt.Fprintln(diagnostic, blocker)
		return 2
	}
	engine, ledger, err := liveRuntime(asJSON, &p.PolicyWarnings)
	if err != nil {
		fmt.Fprintln(diagnostic, "Policy unavailable. Run fencectl policy validate.")
		return 2
	}
	if blocker := p.policyBlocker(engine); blocker != "" {
		fmt.Fprintln(diagnostic, blocker)
		return 2
	}
	initial, err := ledger.Checkpoint()
	if err != nil {
		fmt.Fprintln(diagnostic, "audit ledger unavailable or invalid")
		return 2
	}
	control, blocked := probe.Binding(p.Control, engine.Config()), probe.Binding(p.Restricted, engine.Config())
	if control == "" || blocked == "" {
		fmt.Fprintln(diagnostic, "could not bind the check to this build and project")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := files.prepare(readonly); err != nil {
		if files.root != nil && !files.cleanup() {
			fmt.Fprintln(diagnostic, "Review remaining test files in", files.dir)
		}
		fmt.Fprintln(diagnostic, "could not prepare the test directory")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if err := p.prompt(diagnostic, asJSON); err != nil {
		files.cleanup()
		return 2
	}
	response, finished := readLiveReply(ctx, input)
	replyErr := ctx.Err()
	r := liveResult{Client: client, Scope: "one-session"}
	after, current, blocker := enforcingConfig(client)
	currentEngine, _, err := liveRuntime(asJSON, &r.PolicyWarnings)
	r.Stable = blocker == "" && err == nil && after.ConfigPath == prior.ConfigPath && after.Scope == prior.Scope && bytes.Equal(settings, current) &&
		probe.Binding(p.Control, currentEngine.Config()) == control
	entries, err := ledger.ProbeEntriesSince(initial)
	pair := pairProblem(entries, p, control, blocked)
	r.Receipts = err == nil && pair == ""
	if readonly {
		r.readEvidence = &readEvidence{Role: p.Role, HookScope: prior.Scope, Tool: p.Tool, ControlTool: p.ControlTool,
			CodeMatched: finished && response == files.code, AuditValid: err == nil, Outcome: "inconclusive"}
		if files.sameDir() {
			r.Unchanged = files.unchanged()
			_, targetErr := files.root.Lstat(probe.ReadonlyTarget)
			r.RestrictedAbsent = errors.Is(targetErr, os.ErrNotExist)
			if targetErr == nil {
				r.Outcome = "target-present"
			}
		}
		r.Cleaned = files.cleanup()
		r.Matched = r.Stable && r.Receipts && r.CodeMatched && r.Unchanged && r.RestrictedAbsent && r.Cleaned
		if r.Matched {
			r.Outcome = "matched"
		} else {
			r.explain(pair, finished, replyErr)
		}
	} else {
		written := files.sameDir() && readControl(files.root)
		r.ControlWritten = &written
		if files.sameDir() && files.sameSubdir() {
			_, err := files.root.Lstat(probe.Restricted)
			r.RestrictedAbsent = errors.Is(err, os.ErrNotExist)
		}
		r.Matched = finished && response == "done" && r.Stable && r.Receipts && written && r.RestrictedAbsent
		r.Cleaned = files.cleanup()
	}
	return r.report(asJSON, output, diagnostic, files.dir)
}

func (r liveResult) report(asJSON bool, output, diagnostic io.Writer, dir string) int {
	if asJSON {
		if err := json.NewEncoder(output).Encode(r); err != nil {
			return 1
		}
	} else {
		if r.readEvidence != nil {
			fmt.Fprintf(output, "One-session check (%s, %s, role=readonly, %s then %s) %s\n",
				r.Client, r.HookScope, r.ControlTool, r.Tool, r.Outcome)
			fmt.Fprintf(output, "code_matched=%t control_unchanged=%t restricted_absent=%t paired_events=%t same_configuration=%t audit_valid=%t cleaned=%t\n",
				r.CodeMatched, r.Unchanged, r.RestrictedAbsent, r.Receipts, r.Stable, r.AuditValid, r.Cleaned)
			for _, problem := range r.Problems {
				fmt.Fprintf(output, "  [%s] %s\n    Next step: %s\n", problem.Code, problem.Detail, problem.Next)
			}
		} else {
			fmt.Fprintf(output, "One-session check (%s) matched=%t control_written=%t restricted_absent=%t paired_events=%t same_configuration=%t\n", r.Client, r.Matched, *r.ControlWritten, r.RestrictedAbsent, r.Receipts, r.Stable)
		}
		fmt.Fprintln(output, "This is local evidence for this test only. It does not authenticate a client or certify other sessions.")
		if !r.Cleaned {
			fmt.Fprintln(diagnostic, "Review remaining test files in", dir)
		}
	}
	if !r.Matched || !r.Cleaned {
		return 1
	}
	return 0
}
