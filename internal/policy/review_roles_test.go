package policy

import "testing"

// Only the policy parser sees these arguments. No package manager is invoked.
func TestReviewRolesDistinguishInspectionsFromMutations(t *testing.T) {
	for _, role := range []string{"readonly", "reviewer"} {
		cfg := DefaultConfig()
		cfg.Role = role
		engine, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			command  string
			mutation bool
		}{
			{"sed -i 's/demo/sample/' notes.txt", true}, {"sed -n '1p' notes.txt", false},
			{"pnpm add demo", true}, {"npm i demo", true}, {"npm list", false},
			{"pip3 uninstall demo", true}, {"pip list", false},
			{"cargo add demo", true}, {"cargo tree", false},
		} {
			d := engine.EvaluateCommand(tc.command)
			found := false
			for _, f := range d.Findings {
				if f.RuleID == "role/"+role+"-write-blocked" && f.Action == ActionDeny {
					found = true
				}
			}
			if found != tc.mutation {
				t.Errorf("%s %s: %+v", role, tc.command, d)
			}
		}
	}
}

func TestReplayCountsOnlyShellCommands(t *testing.T) {
	engine, err := NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	report := Replay(engine, []ReplayRecord{
		{Command: "tool:Read"}, {Command: "mcp:search"}, {Command: "search", Source: "mcp:fixture"},
		{Command: "git status", PreviousAction: ActionAllow}, {Command: " "},
	})
	if report.SkippedStructured != 3 || report.SkippedEmpty != 1 || report.TotalReplayed != 1 || report.Unchanged != 1 || len(report.Deltas) != 0 {
		t.Fatalf("unexpected replay: %+v", report)
	}
}

func TestStrictToolDecisionRetainsRule(t *testing.T) {
	for _, strict := range []bool{false, true} {
		cfg := DefaultConfig()
		cfg.StrictConfirm = strict
		engine, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		d := engine.EvaluateToolCall("Write", map[string]any{"file_path": "AGENTS.md", "content": "review"})
		want := ActionConfirm
		if strict {
			want = ActionDeny
		}
		if d.Action != want || len(d.Findings) == 0 || d.Findings[0].Action != want {
			t.Errorf("strict %t: %+v", strict, d)
		}
	}
}
