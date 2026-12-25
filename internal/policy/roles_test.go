package policy

import "testing"

func TestMultiAgentRolesLeastPrivilegeAndMonotonic(t *testing.T) {
	// 1. readonly blocks writes, git commit, and curl egress; allows git diff & Read.
	roCfg := DefaultConfig()
	roCfg.Role = "readonly"
	roEng, err := NewEngine(roCfg)
	if err != nil {
		t.Fatal(err)
	}
	if dec := roEng.EvaluateCommand("echo hi > out.txt"); dec.Action != ActionDeny {
		t.Fatalf("readonly should deny shell redirect write, got %s", dec.Action)
	}
	if dec := roEng.EvaluateCommand("curl https://example.com"); dec.Action != ActionDeny {
		t.Fatalf("readonly should deny curl egress, got %s", dec.Action)
	}
	if dec := roEng.EvaluateToolCall("Write", map[string]any{"file_path": "a.go"}); dec.Action != ActionDeny {
		t.Fatalf("readonly should deny Write tool, got %s", dec.Action)
	}
	if dec := roEng.EvaluateToolCall("WebFetch", map[string]any{"url": "https://example.com"}); dec.Action != ActionDeny {
		t.Fatalf("readonly should deny WebFetch tool, got %s", dec.Action)
	}
	if dec := roEng.EvaluateCommand("git diff --stat"); dec.Action != ActionAllow {
		t.Fatalf("readonly should allow git diff, got %s (%+v)", dec.Action, dec.Findings)
	}
	if dec := roEng.EvaluateToolCall("Read", map[string]any{"file_path": "README.md"}); dec.Action != ActionAllow {
		t.Fatalf("readonly should allow Read tool, got %s", dec.Action)
	}

	// 2. reviewer blocks writes & git commit, allows go test & git log.
	revCfg := DefaultConfig()
	revCfg.Role = "reviewer"
	revEng, err := NewEngine(revCfg)
	if err != nil {
		t.Fatal(err)
	}
	if dec := revEng.EvaluateCommand("git commit -m 'bad'"); dec.Action != ActionDeny {
		t.Fatalf("reviewer should deny git commit, got %s", dec.Action)
	}
	if dec := revEng.EvaluateToolCall("Edit", map[string]any{"file_path": "main.go"}); dec.Action != ActionDeny {
		t.Fatalf("reviewer should deny Edit tool, got %s", dec.Action)
	}
	if dec := revEng.EvaluateCommand("go test ./..."); dec.Action != ActionAllow {
		t.Fatalf("reviewer should allow go test, got %s", dec.Action)
	}

	// 3. coder allows local edits & git commit, denies git push & npm publish.
	coderCfg := DefaultConfig()
	coderCfg.Role = "coder"
	coderEng, err := NewEngine(coderCfg)
	if err != nil {
		t.Fatal(err)
	}
	if dec := coderEng.EvaluateCommand("git commit -m 'feat: ok'"); dec.Action != ActionAllow {
		t.Fatalf("coder should allow local git commit, got %s", dec.Action)
	}
	if dec := coderEng.EvaluateCommand("git push origin main"); dec.Action != ActionDeny {
		t.Fatalf("coder should deny git push, got %s", dec.Action)
	}
	if dec := coderEng.EvaluateCommand("npm publish"); dec.Action != ActionDeny {
		t.Fatalf("coder should deny npm publish, got %s", dec.Action)
	}

	// 4. Monotonic merge prevents repo from downgrading global readonly -> coder.
	g := DefaultConfig()
	g.Role = "readonly"
	r := DefaultConfig()
	r.Role = "coder"
	merged, attempts := MergeMonotonic(g, r)
	if merged.Role != "readonly" || len(attempts) == 0 {
		t.Fatalf("expected monotonic role downgrade blocked (role=readonly), got role=%q attempts=%+v", merged.Role, attempts)
	}
}
