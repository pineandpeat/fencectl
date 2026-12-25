package monitor

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestWatchOnceRendersLiveDashboardWithIntegrityAndRules(t *testing.T) {
	ledger := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	_, _ = ledger.Append("hook:codex:bash", policy.Decision{Command: "git status", Action: policy.ActionAllow}, 1, nil)
	_, _ = ledger.Append("hook:claude:bash", policy.Decision{
		Command: "rm -r -f /",
		Action:  policy.ActionDeny,
		Findings: []policy.Finding{{
			RuleID: "fs/rm-critical-path",
			Action: policy.ActionDeny,
		}},
	}, 1, nil)

	var out bytes.Buffer
	err := Watch(context.Background(), ledger, &out, Options{Once: true, Limit: 10, Color: false})
	if err != nil {
		t.Fatalf("Watch once: %v", err)
	}
	text := out.String()
	for _, want := range []string{"VALID (SHA-256 chain intact)", "total=2", "hook:codex:bash", "fs/rm-critical-path", "DENY"} {
		if !strings.Contains(text, want) {
			t.Errorf("expected %q in rendered monitor frame:\n%s", want, text)
		}
	}
}
