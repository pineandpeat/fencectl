package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPolicySuiteRequiresUnambiguousAssertions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks.yaml")
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("null policy inherited default permissions")
	}
	for _, doc := range []string{
		"{", "tests: []", "tests: [{expect: allow}]", "tests: [{comand: echo, expect: allow}]",
		"tests: [{command: 'git status', expect: allow, expected_rule: wrong}]",
		"tests: [{command: 'git status', tool: Read, expect: allow}]",
		"tests: [{command: 'git status', args: {}, expect: allow}]",
		"tests: [{command: 'git status', expect: allow}]\n---\ntests: []",
		"tests: [{command: 'git status', expect: skip}]",
		"tests: [{command: 'git status', args: PRIVATE_SAMPLE, expect: allow}]",
	} {
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadTestSuite(path)
		if err == nil {
			t.Errorf("invalid suite accepted: %s", doc)
		} else if strings.Contains(err.Error(), "PRIVATE_SAMPLE") {
			t.Error("included input values in diagnostic")
		}
	}
	e, err := NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	suite := TestSuite{Tests: []TestCase{
		{Command: "git status", Expect: "allow", ExpectRule: "missing"},
		{Tool: "Read", Args: map[string]any{"path": "notes.txt"}, Expect: "wrong"},
		{Command: "echo test", Expect: "ALLOW"},
	}}
	rep := RunTestSuite(e, &suite)
	if rep.Passed != 1 || rep.Failed != 2 || rep.Results[0].Name != "case-1" || !strings.Contains(rep.Results[0].Message, "expected rule") {
		t.Fatal(rep)
	}
}

func TestWorkspaceRootsAndRelativePaths(t *testing.T) {
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		root, path string
		outside    bool
	}{
		{".", "notes", false}, {".", "-", false}, {".", "/dev/null", false}, {".", "/dev/null-backup", true},
		{".", filepath.Join(cwd, "notes"), false}, {".", filepath.Join(filepath.Dir(cwd), "notes"), true},
		{".", "../other", true}, {".", "${HOME}/file", true},
		{"/", "/work/file", false}, {"/work", "/work-copy", true}, {"/work", "notes", false},
	} {
		if got := isOutsideWorkspace(item.path, item.root); got != item.outside {
			t.Errorf("root=%s path=%s outside=%t", item.root, item.path, got)
		}
	}
	if pathCleanSlash("project/notes") != "/project/notes" {
		t.Error("relative normalization")
	}
	cfg := DefaultConfig()
	cfg.WorkspaceRoot = "."
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Evaluate text only. No command is executed.
	for _, cmd := range []string{"tee ../file", "chmod 644 ../file", "chown team ../file", "mv ../source copy", "cp local ../dest"} {
		if d := e.EvaluateCommand(cmd); d.Action != ActionDeny {
			t.Errorf("expected outside workspace refusal for %s: %s", cmd, d.Action)
		}
	}
	if d := e.EvaluateCommand("cp ../source copy"); d.Action != ActionAllow {
		t.Fatalf("local destination: %s", d.Action)
	}
	if !isProtectedSystemTarget("/etc/example", nil) || isProtectedSystemTarget("", nil) || isCriticalPath("") || isSecretFile("") {
		t.Error("empty path classification")
	}
}

func TestStructuredPolicyInputsArePredictable(t *testing.T) {
	for _, value := range []any{true, "yes", 1, 1.0, json.Number("1")} {
		if len(CheckSandboxDisableArgs("tool", map[string]any{"no_sandbox": value})) != 1 {
			t.Error(value)
		}
	}
	for _, value := range []any{false, "false", 0, 0.0, json.Number("0"), nil} {
		if len(CheckSandboxDisableArgs("tool", map[string]any{"no_sandbox": value})) != 0 {
			t.Error(value)
		}
	}
	for _, value := range []any{false, "off", "none", "0", " NO "} {
		if !isExplicitFalseArg(value) {
			t.Error(value)
		}
	}
	if isExplicitFalseArg(nil) || isExplicitFalseArg("enabled") {
		t.Error("reported sandbox disabled")
	}
	e, err := NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cwd := range []string{"/etc", "/home/user/.ssh", "project/.codex"} {
		if !isDangerousCWDTarget(cwd) {
			t.Error(cwd)
		}
	}
	if !isHostCredentialVault("id_ed25519_lab") || isHostCredentialVault("id_ed25519_lab.pub") {
		t.Error("credential name classification")
	}
	if out := e.EvaluateToolCall("Write", map[string]any{"working_directory": "docs", "path": "README.md"}); out.Action != ActionAllow {
		t.Error(out.Action)
	}
	if out := e.EvaluateToolCall("Write", map[string]any{"cwd": "/etc", "path": "notes.txt"}); out.Action != ActionDeny {
		t.Error(out.Action)
	}
	if out := e.EvaluateToolCall("Read", map[string]any{"cwd": " ", "path": "README.md"}); out.Action != ActionAllow {
		t.Error(out.Action)
	}
	values := map[string]any{"a": []string{"one"}, "b": []any{"two", false, []any{"three"}}}
	for i := 0; i < 25; i++ {
		if got := extractStrings(values); !slices.Equal(got, []string{"one", "two", "three"}) {
			t.Errorf("unstable argument order %v", got)
			break
		}
	}
	for _, addr := range []string{"1..1", "4294967296", "1.16777216", "1.1.65536", "1.1.1.256"} {
		if ParseIPFlexible(addr) != nil {
			t.Error("invalid address accepted")
		}
	}
	if ip := ParseIPFlexible("192.0.513"); ip == nil || ip.String() != "192.0.2.1" {
		t.Error("valid documentation address")
	}
	if !isDNSRebindingOrInternalHost("localhost") {
		t.Error("local hostname")
	}
	for _, args := range [][]string{{"-v=work:/data"}, {"--volume=work:/data"}, {"--mount=type=volume,src=work,dst=/data"}} {
		if hasDangerousHostMount(args) {
			t.Error(args)
		}
	}
	if sub, rest := extractGitSubcommand([]string{"-C", ".", "--", "status", "--short"}); sub != "status" || len(rest) != 1 {
		t.Error(sub, rest)
	}
	if sub, rest := extractGitSubcommand([]string{"--"}); sub != "" || rest != nil {
		t.Error(sub, rest)
	}
}
