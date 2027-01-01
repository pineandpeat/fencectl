package policy

import "testing"

func TestOperatorReviewCannotWeakenPolicy(t *testing.T) {
	for _, role := range []string{"", "coder", "reviewer", "readonly"} {
		cfg := DefaultConfig()
		cfg.ReviewEdits, cfg.Role = true, role
		cfg.ProtectedPaths = append(cfg.ProtectedPaths, "private")
		engine, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"notes.md", "private/notes.md", "AGENTS.md", ".env", ".fencectl.yaml"} {
			want := path == "notes.md" && (role == "" || role == "coder")
			if engine.ReviewEligible(path) != want {
				t.Errorf("base %q path %q: expected eligibility %t", role, path, want)
			}
			args := map[string]any{"file_path": path, "content": "ordinary note"}
			if engine.EvaluateToolCall("Write", args).Action != ActionDeny || engine.EvaluateNativeWrite("Write", args).Action != ActionDeny {
				t.Fatal("changed the client decision")
			}
		}
		for _, cmd := range []string{"fencectl review --from draft.txt -apply notes.md", "/bin/fencectl review --apply=true --from draft.txt notes.md", "FENCECTL.EXE review --apply --from draft.txt notes.md"} {
			if engine.EvaluateCommand(cmd).Action != ActionDeny {
				t.Errorf("client could apply with %s", cmd)
			}
		}
		if role == "coder" && engine.EvaluateCommand("twine upload dist").Action != ActionDeny {
			t.Error("lost the coder restriction")
		}
		if cfg.Role != role || engine.Config().AgentRole() != "readonly" {
			t.Error("base role mutated")
		}
	}
	for _, cfg := range []*Config{{Mode: "shadow"}, {DisabledPacks: []string{"role"}}, {DisabledRules: []string{"role/readonly-write-blocked"}}, {DisabledRules: []string{"ROLE/readonly-egress-blocked"}}} {
		cfg.ReviewEdits = true
		if _, err := NewEngine(cfg); err == nil {
			t.Errorf("incompatible policy accepted: %+v", cfg)
		}
	}
}
