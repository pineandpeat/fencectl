package policy

import "testing"

func TestPolicyReplayDetectsNewlyBlockedCommands(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Profile = "strict"
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}

	records := []ReplayRecord{
		{Seq: 1, Source: "cli:check", Command: "git status", PreviousAction: ActionAllow},
		{Seq: 2, Source: "cli:check", Command: "npm publish", PreviousAction: ActionConfirm},
		{Seq: 3, Source: "cli:check", Command: "LD_PRELOAD=/tmp/evil.so ls", PreviousAction: ActionAllow},
	}

	rep := Replay(eng, records)
	if rep.TotalReplayed != 3 {
		t.Fatalf("expected 3 replayed, got %d", rep.TotalReplayed)
	}
	if rep.Unchanged != 1 || rep.NewlyBlocked != 1 {
		t.Fatalf("unexpected replay summary: %+v", rep)
	}
	if len(rep.Deltas) != 2 {
		t.Fatalf("expected 2 deltas (confirm->deny and allow->deny), got %d", len(rep.Deltas))
	}
}
