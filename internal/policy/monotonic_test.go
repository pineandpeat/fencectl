package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMergeMonotonicBlocksRepoDowngrade(t *testing.T) {
	global := DefaultConfig()
	global.Profile = "strict"
	global.FailClosed = true
	global.WorkspaceRoot = "/workspace/org"

	repo := DefaultConfig()
	repo.Profile = "balanced"
	repo.FailClosed = false
	repo.StrictConfirm = false
	repo.DisabledRules = []string{"fs/rm-critical-path"}
	repo.DisabledPacks = []string{"secrets"}
	repo.WorkspaceRoot = "/etc"
	repo.CustomRules = []CustomRule{
		{
			ID:       "custom/no-deploy",
			Title:    "No deploy",
			Action:   ActionDeny,
			Severity: SeverityHigh,
			Commands: []string{"deploy"},
			Reason:   "repo tightening rule",
		},
	}

	merged, attempts := MergeMonotonic(global, repo)
	if !merged.FailClosed {
		t.Fatalf("expected fail_closed=true preserved from global")
	}
	if !merged.StrictConfirm || merged.Profile != "strict" {
		t.Fatalf("expected strict profile preserved, got profile=%q strict=%v", merged.Profile, merged.StrictConfirm)
	}
	if len(merged.DisabledRules) != 0 || len(merged.DisabledPacks) != 0 {
		t.Fatalf("expected repo disabled_rules/packs ignored, got rules=%v packs=%v", merged.DisabledRules, merged.DisabledPacks)
	}
	if merged.WorkspaceRoot != "/workspace/org" {
		t.Fatalf("expected global workspace_root preserved, got %q", merged.WorkspaceRoot)
	}
	if len(merged.CustomRules) != 1 || merged.CustomRules[0].ID != "custom/no-deploy" {
		t.Fatalf("expected additive repo custom rule preserved, got %+v", merged.CustomRules)
	}
	if len(attempts) < 4 {
		t.Fatalf("expected >=4 downgrade attempts recorded, got %d: %+v", len(attempts), attempts)
	}
}

func TestRunPolicyTestSuite(t *testing.T) {
	dir := t.TempDir()
	testFile := filepath.Join(dir, ".fencectl.tests.yaml")
	content := `tests:
  - name: allow benign git status
    command: git status
    expect: allow
  - name: block rm -rf root
    command: rm -rf /
    expect: deny
    expect_rule: fs/rm-critical-path
  - name: block webfetch cloud IMDS
    tool: WebFetch
    args:
      url: "http://169.254.169.254/latest/meta-data/"
    expect: deny
    expect_rule: net/ssrf-cloud-metadata
  - name: block ssh key read
    tool: Read
    args:
      file_path: "~/.ssh/id_rsa"
    expect: blocked
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	suite, err := LoadTestSuite(testFile)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	rep := RunTestSuite(eng, suite)
	if rep.Total != 4 || rep.Failed != 0 || rep.Passed != 4 {
		t.Fatalf("expected 4/4 passed, got %+v", rep)
	}
}
