package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPolicyDiscoveryRejectsMalformedInput(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if c, e := LoadConfig(""); e != nil || !c.FailClosed {
		t.Fatal("missing default policy")
	}
	if _, e := LoadConfig(dir); e == nil {
		t.Fatal("accepted directory")
	}
	const path = ".fencectl.yaml"
	for _, bad := range []string{strings.Repeat(" ", (1<<20)+1), "profile: strict\n---\nprofile: balanced\n", "role: unknown\n", "mode: incorrect\n", "version: 9\n", "apiVersion: private-id\n", "custom_rules: [{id: x}, {id: X}]\n", "custom_rules: [{id: x, action: other}]\n", "custom_rules: [{id: x, severity: other}]\n", "custom_rules: [{id: x, arg_regex: '['}]\n", "default_action: unsafe\n"} {
		if e := os.WriteFile(path, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := LoadConfig(""); e == nil || strings.Contains(e.Error(), "private-id") {
			t.Fatal("accepted or exposed malformed config")
		}
	}
	if e := os.WriteFile(path, []byte("default_action: ''\nlock_file_path: ''\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadConfig(""); e != nil || c.DefaultAction != ActionAllow || c.LockFilePath != ".fencectl.lock" {
		t.Fatal("lost defaults")
	}
	if ValidateConfig(nil) == nil || (*Config)(nil).IsShadow() {
		t.Fatal("accepted nil config")
	}
	if _, e := NewEngine(nil); e != nil {
		t.Fatal(e)
	}
	for _, c := range []*Config{{Role: "missing"}, {Profile: "missing"}} {
		if _, e := NewEngine(c); e == nil {
			t.Fatal("invalid engine")
		}
	}
}

func TestEffectivePolicyUsesOperatorPathsAndTighterWorkspace(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	global := DefaultGlobalPolicyPath()
	if err := os.MkdirAll(filepath.Dir(global), 0700); err != nil {
		t.Fatal(err)
	}
	save := func(name, raw string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	save(global, "profile: unknown\n")
	if _, _, e := LoadEffectiveConfig("", ""); e == nil {
		t.Fatal("ignored bad user policy")
	}
	save(global, "profile: strict\nrole: reviewer\naudit_log_path: trusted-log\nlock_file_path: trusted-lock\n")
	save(".fencectl.yaml", "mode: shadow\nrole: coder\naudit_log_path: repo-log\nlock_file_path: repo-lock\n")
	c, attempts, e := LoadEffectiveConfig("", "")
	if e != nil || c.AuditLogPath != "trusted-log" || c.LockFilePath != "trusted-lock" || c.Profile != "strict" || c.Role != "reviewer" || c.IsShadow() {
		t.Fatalf("lost baseline %v", e)
	}
	var fields []string
	for _, a := range attempts {
		fields = append(fields, a.Field)
	}
	for _, field := range []string{"audit_log_path", "lock_file_path", "role", "mode"} {
		if !slices.Contains(fields, field) {
			t.Errorf("not reported %s", field)
		}
	}
	c.WorkspaceRoot = home
	sub := filepath.Dir(global)
	if err := c.Constrain(sub, "balanced", "coder"); err != nil || c.WorkspaceRoot != sub || c.Profile != "strict" || c.Role != "reviewer" {
		t.Fatal("could not narrow workspace")
	}
	if err := c.Constrain(home, "", ""); err == nil || c.WorkspaceRoot != sub {
		t.Fatal("widened workspace")
	}
	if err := c.Constrain(filepath.Join(sub, "missing"), "", ""); err == nil {
		t.Fatal("unverified subdir")
	}
	if e := c.Constrain(home, "ci", "readonly"); e == nil || c.Role != "reviewer" {
		t.Error("failed validation changed applied constraints")
	}
	if e := c.Constrain("", "missing", "readonly"); e == nil || c.Role != "reviewer" {
		t.Error("bad profile mutated role")
	}
}

func TestMergePolicyClonesListsAndPreservesHigherPriority(t *testing.T) {
	base := &Config{Mode: "shadow", DisabledPacks: []string{" review ", ""}, DisabledRules: []string{" EXAMPLE "}, CustomRules: []CustomRule{{ID: "base", Commands: []string{"print"}, Action: ActionDeny}}}
	if c, _ := MergeMonotonic(nil, nil); !c.FailClosed {
		t.Fatal("wrong defaults")
	}
	for _, pair := range [][2]*Config{{nil, base}, {base, nil}} {
		c, _ := MergeMonotonic(pair[0], pair[1])
		c.CustomRules[0].Commands[0] = "edit"
		if base.CustomRules[0].Commands[0] != "print" {
			t.Fatal("mutated caller data")
		}
	}
	root := t.TempDir()
	repo := &Config{Version: 1, Profile: "strict", Mode: "enforce", WorkspaceRoot: root, CustomRules: []CustomRule{{ID: "BASE", Action: ActionAllow}, {ID: "extra"}}}
	merged, _ := MergeMonotonic(base, repo)
	if merged.Profile != "strict" || merged.WorkspaceRoot != root || merged.Mode != "enforce" || merged.LockFilePath != ".fencectl.lock" || merged.Version != 1 || len(merged.CustomRules) != 2 || merged.CustomRules[0].Action != ActionDeny {
		t.Fatal("lost merge invariants")
	}
	base.WorkspaceRoot = root
	repo.WorkspaceRoot = filepath.Join(root, "child")
	if err := os.Mkdir(repo.WorkspaceRoot, 0700); err != nil {
		t.Fatal(err)
	}
	repo.Mode = ""
	if c, _ := MergeMonotonic(base, repo); !c.IsShadow() || c.WorkspaceRoot != repo.WorkspaceRoot {
		t.Fatal("lost shadow preference or narrower root")
	}
}

func TestCustomRuleMatchingAndDisablement(t *testing.T) {
	c := DefaultConfig()
	c.CustomRules = []CustomRule{{ID: "site/example", Commands: []string{"report"}, RequireFlags: []string{"output"}, ArgRegex: "csv", PathPrefixes: []string{"results/"}}}
	const match = "report --output results/a.csv"
	run := func(cmd string) Decision {
		t.Helper()
		e, err := NewEngine(c)
		if err != nil {
			t.Fatal(err)
		}
		return e.EvaluateCommand(cmd)
	}
	for _, cmd := range []string{"report results/a.csv", "report --output results/a.txt", "report --output public/a.csv", "echo --output results/a.csv"} {
		if d := run(cmd); d.Action != ActionAllow {
			t.Fatal("mismatched filter")
		}
	}
	if d := run(match); d.Action != ActionDeny || len(d.Findings) != 1 || d.Findings[0].Severity != SeverityHigh {
		t.Fatal("missing custom default")
	}
	c.CustomRules[0].Action = ActionConfirm
	if d := run(match); d.Action != ActionConfirm {
		t.Fatal("confirm not applied")
	}
	c.StrictConfirm = true
	if d := run(match); d.Action != ActionDeny {
		t.Fatal("strict must deny")
	}
	c.DisabledPacks = []string{" SITE "}
	if d := run(match); d.Action != ActionAllow {
		t.Fatal("disabled pack applied")
	}
	c.DisabledPacks = nil
	c.DisabledRules = []string{"Site/example"}
	if d := run(match); d.Action != ActionAllow {
		t.Fatal("disabled rule applied")
	}
	if !isSensitivePath("tmp/report.private", []string{"*.private"}) || !isCommandParam("code", "terminal") {
		t.Fatal("custom path or tool alias missing")
	}
}
