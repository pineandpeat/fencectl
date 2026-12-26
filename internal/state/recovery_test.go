package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestUnknownOrInconsistentStateIsPreserved(t *testing.T) {
	for _, data := range []string{
		"{", "null", "{}", `{"version":1,"sessions":{"a":{"session_id":"a","LOCKED":false}}}`, `{"version":2,"sessions":{}}`,
		`{"version":1,"sessions":null}`,
		`{"version":1,"sessions":{"a":{"session_id":"a","locked":false,"future_lock":true}}}`,
		`{"version":1,"sessions":{"a":{"session_id":"a","locked":null}}}`,
		`{"version":1,"sessions":{"a":{"session_id":"a"}}}`,
		`{"version":1,"sessions":{"a":null}}`,
		`{"version":1,"sessions":{"a":{"session_id":"b","locked":true}}}`,
		`{"version":1,"sessions":{"a":{"session_id":"a","locked":true}},"sessions":{}}`,
	} {
		t.Run(data, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			s := Open(path)
			now := time.Now()
			d := policy.Decision{Action: policy.ActionAllow}
			if got := s.EvaluateAndRecord("a", d, true, false, false, "", now); got.Action != policy.ActionDeny || !hasRule(got.Findings, "state/corrupt-store-lockdown") {
				t.Errorf("not blocked %v", got)
			}
			if _, err := s.RecordOutcome("a", d, false, false, "", now); err == nil {
				t.Error("record succeeded")
			}
			if _, err := s.ActiveAlerts(now); err == nil {
				t.Error("reported successful read")
			}
			if _, err := s.Unlock("a"); err == nil {
				t.Error("unlock succeeded")
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != data {
				t.Error("unrecognized state replaced")
			}
		})
	}
}

func TestLockedSessionRetainsDenialsThroughRepeatedChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := Open(path)
	s.DenyThreshold = 1
	now := time.Now().UTC()
	allow := policy.Decision{Action: policy.ActionAllow}
	if got := s.EvaluateAndRecord("  ", allow, true, false, true, "", now); got.Action != policy.ActionAllow {
		t.Fatal(got)
	}
	if x, err := s.RecordOutcome("", allow, true, true, "", now); x != nil || err != nil {
		t.Fatal(x, err)
	}
	if x := s.PreCheck("", true, true, now); len(x) > 0 {
		t.Fatal(x)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("state unexpectedly written")
	}
	if x := s.PreCheck("a", true, true, now); len(x) > 0 {
		t.Fatal(x)
	}
	s.EvaluateAndRecord("a", policy.Decision{Action: policy.ActionDeny}, false, false, true, "sensitive-path", now)
	d := Open(path).EvaluateAndRecord("a", allow, true, true, false, "", now)
	if d.Action != policy.ActionDeny || !hasRule(d.Findings, "state/session-lockdown") || !hasRule(d.Findings, "state/tainted-egress-blocked") {
		t.Fatal(d)
	}
	active, err := s.ActiveAlerts(now)
	if err != nil || len(active) != 1 || len(active[0].RecentDenies) != 1 || active[0].TaintedBy != "sensitive-path" {
		t.Fatal(active, err)
	}
	if n, e := s.Unlock("b"); n != 0 || e != nil {
		t.Fatal(n, e)
	}
	if n, e := s.Unlock("a"); n != 1 || e != nil {
		t.Fatal(n, e)
	}
	if got := s.EvaluateAndRecord("a", allow, true, true, false, "", now); got.Action != policy.ActionAllow {
		t.Fatal(got)
	}
}

func TestUnavailableStoreBlocksCheckAndUpdate(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state.lock"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, "file", "state"), filepath.Join(root, "state"), filepath.Join(root, "state.lock")} {
		s := Open(path)
		now := time.Now()
		if !hasRule(s.PreCheck("a", true, true, now), "state/corrupt-store-lockdown") {
			t.Errorf("no warning for %s", path)
		}
		if got := s.EvaluateAndRecord("a", policy.Decision{Action: policy.ActionAllow}, true, false, false, "", now); got.Action != policy.ActionDeny {
			t.Fatal(got)
		}
	}
}
