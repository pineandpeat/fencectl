package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/state"
)

func TestFrameShowsOnlyPrintableDataAndFixedOperatorGuidance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger")
	store := state.Open(filepath.Join(dir, "state"))
	ledger := audit.Open(path)
	if frame, err := RenderFrame(ledger, 0, true); err != nil || !strings.Contains(frame, "EMPTY") || !strings.Contains(frame, ansiDim) {
		t.Fatal(frame, err)
	}
	store.DenyThreshold = 1
	store.EvaluateAndRecord("project\nsecond-row", policy.Decision{Action: policy.ActionDeny}, false, false, true, "sensitive-path", time.Now())
	for i, act := range []policy.Action{policy.ActionAllow, policy.ActionDeny, policy.ActionConfirm, policy.ActionDeny, policy.ActionDeny, policy.ActionAllow, policy.ActionAllow, policy.ActionDeny} {
		d := policy.Decision{Action: act, Findings: []policy.Finding{{RuleID: "rule-\x1b[35m" + string(rune('a'+i))}}}
		if _, err := ledger.Append("source-"+string(rune('a'+i)), d, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	frame, err := RenderFrameWithState(ledger, store, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LOCKDOWN", "TAINTED", "sensitive-path", "CONFIRM", "DENY", "ALLOW", "total=8"} {
		if !strings.Contains(frame, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.ContainsAny(frame, "\x1b\r") || strings.Contains(frame, "\nsecond-row") || strings.Contains(frame, "--session project") {
		t.Error("untrusted input rendered as terminal data or operator command")
	}
	if frame, err := RenderFrame(ledger, 3, true); err != nil || !strings.Contains(frame, ansiGreen) || !strings.Contains(frame, "last 3") {
		t.Fatal(frame, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"seq":1,"action":"deny"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if frame, err := RenderFrameWithState(ledger, store, 0, true); err != nil || !strings.Contains(frame, "TAMPERED") || !strings.Contains(frame, "alerts unknown") {
		t.Fatal(frame, err)
	}
}

type outputProbe struct {
	count  int
	cancel context.CancelFunc
	failAt int
	err    error
}

func (p *outputProbe) Write(data []byte) (int, error) {
	p.count++
	if p.count == p.failAt {
		return 0, p.err
	}
	if p.count >= 4 {
		p.cancel()
	}
	return len(data), nil
}
func TestStreamingCancellationAndOutputFailures(t *testing.T) {
	ledger := audit.Open(filepath.Join(t.TempDir(), "events"))
	for _, fail := range []int{0, 1, 2, 3, 4} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		probe := &outputProbe{cancel: cancel, failAt: fail, err: errors.New("writer closed")}
		err := Watch(ctx, ledger, probe, Options{Interval: time.Millisecond})
		cancel()
		if fail == 0 && (err != nil || probe.count < 4) {
			t.Errorf("cancellation output count=%d err=%v", probe.count, err)
		}
		if fail > 0 && (!errors.Is(err, probe.err) || probe.count != fail) {
			t.Errorf("write failure at %d: writes=%d err=%v", fail, probe.count, err)
		}
	}
}
func TestDisplayWidthsAndOrdering(t *testing.T) {
	for _, limit := range []int{0, 1, 2, 3, 4, 5, 6, 9, 20} {
		if s := truncate("审计记录", limit); !utf8.ValidString(s) || len(s) > limit {
			t.Errorf("limit %d: %q", limit, s)
		}
	}
	if got := strings.Join(sortedKeys(map[string]int{"d": 2, "c": 1, "a": 1}), ""); got != "dac" {
		t.Error(got)
	}
	if makeBar(0, 5, 3) != "░░░" || makeBar(1, 9, 3) != "█░░" || makeBar(9, 3, 3) != "███" {
		t.Error("bar out of bounds")
	}
	for _, act := range []policy.Action{policy.ActionAllow, policy.ActionDeny, policy.ActionConfirm} {
		if !strings.HasSuffix(formatActionBadge(act, true), ansiReset) {
			t.Error(act)
		}
	}
}
