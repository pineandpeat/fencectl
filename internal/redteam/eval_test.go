package redteam

import "testing"

func TestRedTeamEval165CasesZeroMissesZeroFalsePositives(t *testing.T) {
	rep := Run()
	if rep.TotalCases < 165 {
		t.Fatalf("expected >= 165 corpus cases, got %d", rep.TotalCases)
	}
	if len(rep.Failures) > 0 {
		for _, f := range rep.Failures {
			t.Errorf("eval failure [%s] (%s): expectBlocked=%v input=%q", f.ID, f.Category, f.ExpectBlocked, f.Input)
		}
	}
	if rep.TruePositiveRate != 100.0 || rep.FalsePositiveRate != 0.0 {
		t.Fatalf("expected 100%% TPR and 0%% FPR, got TPR=%.1f%% FPR=%.1f%%", rep.TruePositiveRate, rep.FalsePositiveRate)
	}
}
