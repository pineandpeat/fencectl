package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// CLI entry points use the process streams. Tests run serially with a clean
// home and dedicated files so even long reports cannot block on a full pipe.
func fixture(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range []string{"CODEX_HOME", "CLAUDE_CONFIG_DIR", "PI_CODING_AGENT_DIR", "FENCECTL_AUDIT_COMMANDS"} {
		t.Setenv(key, "")
	}
	repo := filepath.Join(home, "example")
	if err := os.Mkdir(repo, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	return home
}

func callCLI(t *testing.T, want int, input string, args ...string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	files := make([]*os.File, 3)
	for i, name := range []string{"in", "out", "err"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[i] = f
		defer f.Close()
	}
	if _, err := files[0].WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err := files[0].Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	in, out, errOut := os.Stdin, os.Stdout, os.Stderr
	defer func() { os.Stdin, os.Stdout, os.Stderr = in, out, errOut }()
	os.Stdin, os.Stdout, os.Stderr = files[0], files[1], files[2]
	code := Run(args)
	read := func(f *os.File) string {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	stdout, stderr := read(files[1]), read(files[2])
	if code != want {
		t.Fatalf("%q got exit %d want %d, stdout=%s stderr=%s", args, code, want, stdout, stderr)
	}
	return stdout, stderr
}

func TestCLIInstallInspectObserveRestore(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "install", "all", "--dry-run")
	if _, err := os.Stat(".codex"); !os.IsNotExist(err) {
		t.Fatal("preview changed the directory")
	}
	callCLI(t, 0, "", "install", "all", "--shadow")
	defer func() { callCLI(t, 0, "", "uninstall", "all") }()
	callCLI(t, 0, "", "doctor")
	out, _ := callCLI(t, 0, "", "doctor", "--json")
	var rows []struct {
		ID                              string
		Configured, Verified, Protected bool
		Mode                            string
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range rows {
		if r.Configured {
			count++
			if r.Mode != "shadow" {
				t.Fatalf("unexpected mode %+v", r)
			}
		}
		if r.Verified || r.Protected {
			t.Fatalf("unexpected protection claim %+v", r)
		}
	}
	if count != 6 {
		t.Fatalf("found %d configured agents", count)
	}
	callCLI(t, 0, "", "doctor", "--verify")
	callCLI(t, 0, "", "doctor", "--verify", "--json")
	callCLI(t, 0, "", "doctor", "--deep")
	callCLI(t, 0, "", "doctor", "--deep", "--json")
	callCLI(t, 2, "", "doctor", "--deep", "--verify")
	payload := `{"session_id":"fixture","tool_name":"Write","tool_input":{"file_path":"hello.txt"}}`
	out, _ = callCLI(t, 0, payload, "hook", "claude", "--role", "readonly", "--shadow")
	if out != "" {
		t.Fatalf("unexpected shadow response %q", out)
	}
	out, _ = callCLI(t, 0, payload, "hook", "claude", "--role", "readonly")
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatal(out)
	}
	callCLI(t, 0, "", "verify")
	callCLI(t, 0, "", "audit")
	out, _ = callCLI(t, 0, "", "audit", "--json")
	for _, s := range []string{`"observe"`, `"block"`} {
		if !strings.Contains(out, s) {
			t.Fatal(out)
		}
	}
	callCLI(t, 0, "", "watch", "--once", "--no-color")
	callCLI(t, 0, "", "unlock", "--all")
	callCLI(t, 0, "", "uninstall", "all", "--dry-run")
}

func TestCLISelectedConfigurationAndReplay(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "init")
	callCLI(t, 1, "", "init")
	callCLI(t, 0, "", "policy", "validate")
	callCLI(t, 0, "", "policy", "list")
	callCLI(t, 0, "git status", "check", "--json", "--audit")
	callCLI(t, 0, "", "policy", "replay")
	callCLI(t, 0, "", "policy", "replay", "--json")
	callCLI(t, 0, "", "lock", "--json")
	callCLI(t, 0, "", "lock", "--verify", "--json")
	if err := os.WriteFile("AGENTS.md", []byte("Use go test."), 0600); err != nil {
		t.Fatal(err)
	}
	callCLI(t, 10, "", "lock", "--verify")
	callCLI(t, 10, "", "lock", "--verify", "--sarif")
	callCLI(t, 0, "", "scan", ".")
	for _, format := range []string{"--json", "--sarif"} {
		text, _ := callCLI(t, 0, "", "scan", format, ".")
		if !json.Valid([]byte(text)) {
			t.Fatal(text)
		}
		text, _ = callCLI(t, 0, "+++ b/readme.txt\n@@ -0,0 +1 @@\n+Hello\n", "diff-gate", "--stdin", format)
		if !json.Valid([]byte(text)) {
			t.Fatal(text)
		}
	}
	callCLI(t, 2, "", "scan", "missing")
	callCLI(t, 2, "", "diff-gate", "--staged", "--stdin")
	callCLI(t, 2, "", "lock", "--staged")
	callCLI(t, 2, "", "exec", "--no-net", "--", "echo", "demo")
	callCLI(t, 2, "", "sandbox", "--no-localhost", "--", "echo", "demo")
	callCLI(t, 2, "", "mcp-proxy", "--strict-confirm=false", "--", "unreachable")
	callCLI(t, 2, "", "supply-chain", "--verify-registry", "cargo", "serde")
	if runtime.GOOS != "darwin" {
		callCLI(t, 2, "", "sandbox", "--print-profile")
	}
}

func TestCLIExportWithoutPrivateSamples(t *testing.T) {
	fixture(t)
	const marker = "PRIVATE_CLI_FIXTURE_ONLY"
	callCLI(t, 0, marker, "secret", "set", "demo", "--env", "LAB_TOKEN", "--host", "example.invalid", "--value-stdin")
	for _, args := range [][]string{{"secret", "list"}, {"secret", "list", "--json"}} {
		out, errText := callCLI(t, 0, "", args...)
		if !strings.Contains(out, "LAB_TOKEN") || strings.Contains(out+errText, marker) {
			t.Fatal("incorrect metadata")
		}
	}
	callCLI(t, 0, "", "secret", "rm", "demo")
	callCLI(t, 0, "", "secret", "list")
	input := "+++ b/sample_test.go\n@@ -0,0 +1 @@\n+t.Skip(\"" + marker + "\")\n"
	for _, format := range []string{"--json", "--sarif"} {
		out, errText := callCLI(t, 11, input, "diff-gate", "--stdin", format)
		if strings.Contains(out+errText, marker) || !strings.Contains(out, "diff/test-skip-added") {
			t.Fatal("diff privacy or rule regression")
		}
	}
}
