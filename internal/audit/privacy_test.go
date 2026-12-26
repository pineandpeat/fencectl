package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestDefaultLedgerKeepsDecisionOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	private := "USER_FIXTURE_VALUE"
	d := policy.Decision{Action: policy.ActionConfirm, Command: private, Findings: []policy.Finding{
		{RuleID: "demo/rule", Reason: private, Title: private, File: private, Command: private, Remediation: private},
	}}
	l := Open(path)
	var warnings bytes.Buffer
	l.Record(&warnings, "mcp:call:"+private, d, 0, nil, policy.Block)
	body, err := os.ReadFile(path)
	if err != nil || warnings.Len() != 0 || bytes.Contains(body, []byte(private)) {
		t.Fatalf("unexpected record or error %v %s", err, body)
	}
	entries, err := l.ReadAll()
	if err != nil || len(entries) != 1 || entries[0].Disposition != policy.Block || entries[0].Action != policy.ActionConfirm || entries[0].Findings[0].RuleID != "demo/rule" {
		t.Fatalf("missing decision: %v %v", err, entries)
	}
	Open(dir).Record(&warnings, "test", d, 0, nil, policy.Block)
	if !bytes.Contains(warnings.Bytes(), []byte("audit incomplete")) {
		t.Fatal("write failure was hidden")
	}
}
