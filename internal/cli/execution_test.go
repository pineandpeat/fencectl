package cli

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/sandbox"
)

func TestExecutionRetainsArgumentBoundaries(t *testing.T) {
	gitFixture(t)
	writeFixture(t, ".fencectl.yaml", "custom_rules:\n  - id: local/report\n    commands: [git]\n    path_prefixes: ['release notes']\n    action: deny\n")
	callCLI(t, 10, "", "exec", "--", "git", "status", "--", "release notes.txt")
	callCLI(t, 10, "", "check", "--", "git", "status", "--", "release notes.txt")
	callCLI(t, 0, "", "exec", "--", "git", "status", "--", "release", "notes.txt")
}

func TestCommandLifecycleWithRealGit(t *testing.T) {
	git := gitFixture(t)
	raw := "sk-" + strings.Repeat("Zq2pV", 7)
	git("config", "test.fixture", raw)
	out, diag := callCLI(t, 0, "", "exec", "--redact", "--", "git", "config", "--get", "test.fixture")
	if strings.Contains(out+diag, raw) || !strings.Contains(diag, "redacted") || out == "" {
		t.Fatal("unredacted child output")
	}
	if runtime.GOOS != "windows" {
		out, _ = callCLI(t, 0, "", "exec", "--", "git --version")
		if !strings.Contains(out, "git version") {
			t.Fatal("missing shell output")
		}
	}
	callCLI(t, 1, "", "exec", "--", "git", "config", "--get", "test.absent")
	callCLI(t, 1, "", "exec", "--", "fencectl-no-such-program")
	callCLI(t, 10, "", "exec", "--role", "readonly", "--", "mkdir", "unwanted")
	blocked, _ := callCLI(t, 10, "", "check", "--json", "--role", "readonly", "--", "mkdir", "unwanted")
	if strings.Contains(blocked, "unwanted") {
		t.Fatal("input in reason")
	}
	out, diag = callCLI(t, 0, "", "check", "--shadow", "--audit", "--role", "readonly", "--", "mkdir", "unwanted")
	if !strings.Contains(diag, "SHADOW") {
		t.Fatal("no shadow explanation")
	}
	writeFixture(t, ".fencectl.yaml", "default_action: confirm\n")
	callCLI(t, 11, "git status", "check")
	for _, verb := range []string{"exec", "sandbox"} {
		callCLI(t, 11, "yes\n", verb, "--non-interactive", "--", "mkdir", "unwanted")
	}
	if _, err := os.Stat("unwanted"); !os.IsNotExist(err) {
		t.Fatal("unauthorized command ran")
	}
	b, err := os.ReadFile(audit.DefaultPath())
	if err != nil || strings.Contains(string(b), raw) || !strings.Contains(string(b), "cli:check:shadow") {
		t.Fatal("incorrect audit")
	}
	callCLI(t, 0, "", "verify")
}

func TestHookErrorDialectAndShadow(t *testing.T) {
	fixture(t)
	callCLI(t, 2, "", "hook", "unsupported")
	for _, args := range [][]string{{"hook", "codex", "--config", "missing"}, {"hook", "codex", "extra"}} {
		out, diag := callCLI(t, 2, "", args...)
		if out != "" || !strings.Contains(diag, "hook/config-error") {
			t.Fatal("wrong error response")
		}
	}
	out, diag := callCLI(t, 0, "", "hook", "claude", "--shadow", "--config", "missing")
	if out != "" || !strings.Contains(diag, "SHADOW") {
		t.Fatal("wrong shadow response")
	}
	callCLI(t, 0, `{"tool_name":"Bash","tool_input":{"command":"git status"}}`, "hook", "codex", "--stateless")
	if runtime.GOOS == "darwin" {
		out, _ := callCLI(t, 0, "", "sandbox", "--print-profile", "--workspace", ".", "--allow-host", "lab.invalid")
		if !strings.Contains(out, "macos-seatbelt") || !strings.Contains(out, "network-outbound") {
			t.Fatal("bad sandbox profile")
		}
	}
}

// A rejected platform setup must not launch the requested process.
func TestSandboxErrorsBeforeChildStarts(t *testing.T) {
	fixture(t)
	if runtime.GOOS != "linux" {
		return
	}
	t.Setenv("PATH", t.TempDir())
	if sandbox.BackendName() == "linux-bwrap" {
		t.Fatal("expected isolated PATH")
	}
	for _, args := range [][]string{{"exec", "--sandbox"}, {"sandbox"}, {"sandbox", "--skip-ast"}} {
		_, diag := callCLI(t, 2, "", append(args, "--redact", "--no-net", "--workspace", ".", "--", "/bin/true")...)
		if !strings.Contains(diag, "sandbox error") {
			t.Fatal("missing setup error")
		}
	}
	callCLI(t, 0, "", "verify")
}
