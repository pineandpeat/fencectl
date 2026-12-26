package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestLedgerHashChainAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	ledger := Open(path)

	if _, err := ledger.Append("hook:codex:bash", policy.Decision{Command: "git status", Action: policy.ActionAllow}, 1, nil); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if _, err := ledger.Append("hook:codex:bash", policy.Decision{Command: "rm -rf /", Action: policy.ActionDeny}, 1, nil); err != nil {
		t.Fatalf("append 2: %v", err)
	}

	n, err := ledger.Verify()
	if err != nil || n != 2 {
		t.Fatalf("expected 2 valid records, got n=%d err=%v", n, err)
	}

	raw, _ := os.ReadFile(path)
	_ = os.WriteFile(path, []byte(strings.Replace(string(raw), "hook:codex:bash", "hook:codex:read", 1)), 0o600)
	if _, err := ledger.Verify(); err == nil {
		t.Fatal("expected tamper error, got nil")
	}
}
