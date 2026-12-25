package state

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestCircuitBreakerAutoLockdownAndUnlock(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "state.json"))
	now := time.Now().UTC()
	denyDec := policy.Decision{Action: policy.ActionDeny, Command: "rm -rf /"}

	for i := 0; i < 2; i++ {
		st, err := store.RecordOutcome("sess-1", denyDec, true, false, "", now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if st.Locked {
			t.Fatalf("expected not locked after %d denials", i+1)
		}
	}

	// 3rd denial within 60s trips lockdown!
	st, err := store.RecordOutcome("sess-1", denyDec, true, false, "", now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Locked {
		t.Fatalf("expected session lockdown after 3 denials")
	}

	// Subsequent mutating action must be hard-denied by circuit-breaker.
	findings := store.PreCheck("sess-1", true, false, now.Add(6*time.Second))
	if len(findings) == 0 || findings[0].RuleID != "state/session-lockdown" {
		t.Fatalf("expected state/session-lockdown finding, got %+v", findings)
	}

	// Unlock clears lockdown.
	cleared, err := store.Unlock("sess-1")
	if err != nil || cleared != 1 {
		t.Fatalf("expected 1 session unlocked, got cleared=%d err=%v", cleared, err)
	}
	if f := store.PreCheck("sess-1", true, false, now.Add(7*time.Second)); len(f) != 0 {
		t.Fatalf("expected clean precheck after unlock, got %+v", f)
	}
}

func TestCrossStepSecretTaintBlocksEgress(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "state.json"))
	now := time.Now().UTC()

	// Step 1: Agent touches .env -> session becomes tainted.
	_, err := store.RecordOutcome("sess-taint", policy.Decision{Action: policy.ActionAllow}, false, true, ".env", now)
	if err != nil {
		t.Fatal(err)
	}

	// Step 2: Subsequent egress (WebFetch / curl / MCP) within TTL is hard-denied!
	findings := store.PreCheck("sess-taint", false, true, now.Add(30*time.Second))
	if len(findings) == 0 || findings[0].RuleID != "state/tainted-egress-blocked" {
		t.Fatalf("expected state/tainted-egress-blocked, got %+v", findings)
	}

	// Local read-only non-egress remains allowed.
	if f := store.PreCheck("sess-taint", false, false, now.Add(31*time.Second)); len(f) != 0 {
		t.Fatalf("expected local read-only allowed while tainted, got %+v", f)
	}

	// After TTL expires, egress is permitted again.
	if f := store.PreCheck("sess-taint", false, true, now.Add(6*time.Minute)); len(f) != 0 {
		t.Fatalf("expected taint expired after 6m, got %+v", f)
	}
}

func TestBlastRadiusWriteBurstGuard(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "state.json"))
	store.WriteBurstLimit = 5
	now := time.Now().UTC()

	for i := 0; i < 5; i++ {
		if _, err := store.RecordOutcome("sess-burst", policy.Decision{Action: policy.ActionAllow}, true, false, "", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	findings := store.PreCheck("sess-burst", true, false, now.Add(6*time.Second))
	if len(findings) == 0 || findings[0].RuleID != "state/blast-radius-burst" {
		t.Fatalf("expected state/blast-radius-burst, got %+v", findings)
	}
}
