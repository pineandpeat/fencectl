package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestRecentCountsInstructionsAndKeepsAllHistoryPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	ledger := OpenForReplay(path)
	var warnings bytes.Buffer
	for _, effect := range []policy.Disposition{policy.Observe, policy.Proceed, policy.RequestApproval, policy.Block, ""} {
		ledger.Record(&warnings, "lab", policy.Decision{Action: policy.ActionConfirm, Command: "echo private-fixture"}, 0, nil, effect)
	}
	if warnings.Len() != 0 {
		t.Fatal(warnings.String())
	}
	full, all, err := ledger.Summarize()
	want := Instructions{Proceed: 1, Ask: 1, Block: 1, Observe: 1, Unknown: 1}
	if err != nil || !full.ChainValid || full.ByDisposition != want || full.Total != 5 || full.Confirmed != 5 || len(all) != 5 {
		t.Fatalf("summary %v %v", full, err)
	}
	raw, err := ledger.VerifiedEntries()
	if err != nil || len(raw) != 5 || raw[4].Command == "" {
		t.Fatal("expected private replay data", err)
	}
	for _, limit := range []int{1, 2, 3, 4, 5, 6, 0, -1} {
		summary, entries, err := ledger.SummarizeRecent(limit)
		n := len(all)
		if limit > 0 && limit < n {
			n = limit
		}
		if err != nil || !reflect.DeepEqual(summary, full) || !reflect.DeepEqual(entries, all[len(all)-n:]) {
			t.Fatalf("limit %d changed the summary or tail", limit)
		}
		for _, e := range entries {
			if e.Command != "" {
				t.Fatal("retained private text in public view")
			}
		}
	}
}

func TestVerificationStopsCountingAtTheFirstInvalidRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := Open(path)
	for i := 0; i < 5; i++ {
		if _, err := l.Append("lab", policy.Decision{Action: policy.ActionAllow}, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := bytes.Split(original, []byte("\n"))
	for field, replacement := range map[string]string{`"seq":3`: `"seq":6`, `"prev_hash":"`: `"prev_hash":"different`, `"source":"lab"`: `"source":"other"`} {
		lines := append([][]byte(nil), rows...)
		lines[2] = bytes.Replace(lines[2], []byte(field), []byte(replacement), 1)
		if err := os.WriteFile(path, bytes.Join(lines, []byte("\n")), 0600); err != nil {
			t.Fatal(err)
		}
		n, err := l.Verify()
		if n != 2 || err == nil {
			t.Fatalf("wrong prefix for %s: %d %v", field, n, err)
		}
		if entries, err := l.VerifiedEntries(); err == nil || entries != nil {
			t.Fatal("returned invalid replay")
		}
		s, recent, err := l.SummarizeRecent(1)
		if err != nil || s.ChainValid || s.Total != 5 || len(recent) != 1 || recent[0].Seq != 5 {
			t.Fatal("tail hid history failure")
		}
	}
}
