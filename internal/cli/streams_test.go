package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
)

func TestUnreadableInputDoesNotCreateRecords(t *testing.T) {
	home := fixture(t)
	closed, err := os.Create(filepath.Join(home, "closed"))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	in, output := os.Stdin, os.Stdout
	defer func() { os.Stdin, os.Stdout = in, output }()
	os.Stdin = closed
	for _, args := range [][]string{{"diff-gate", "--stdin"}, {"check", "--audit"}, {"redact", "--json"}, {"secret", "set", "local", "--value-stdin", "--host", "lab.invalid"}} {
		if code := Run(args); code != 2 {
			t.Errorf("closed input %v: exit %d", args, code)
		}
	}
	for _, path := range []string{audit.DefaultPath(), filepath.Join(home, ".fencectl", "secrets.vault")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Error("changed state on input error")
		}
	}
	os.Stdin = in
	callCLI(t, 0, "", "check", "--audit", "git status")
	os.Stdout = closed
	if code := Run([]string{"attest"}); code != 1 {
		t.Error("output error reported success")
	}
}

func TestProtocolSelfCheckUnderObserveOnlyPolicy(t *testing.T) {
	fixture(t)
	writeFixture(t, "observe.yaml", "mode: shadow\n")
	for _, opts := range [][]string{{}, {"--json"}} {
		out, _ := callCLI(t, 1, "", append([]string{"doctor", "--verify", "--config", "observe.yaml"}, opts...)...)
		if len(opts) == 0 {
			if !strings.Contains(out, "[FAIL]") || !strings.Contains(out, "Protocol self-check only") {
				t.Error(out)
			}
		} else {
			var report struct {
				Failed int    `json:"failed"`
				Host   bool   `json:"host_verified"`
				Scope  string `json:"scope"`
			}
			if json.Unmarshal([]byte(out), &report) != nil || report.Failed == 0 || report.Host || report.Scope != "protocol_only" {
				t.Errorf("unexpected report %s", out)
			}
		}
	}
}

func TestProxyLocalCommandAndMissingSandboxTarget(t *testing.T) {
	fixture(t)
	out, _ := callCLI(t, 0, "", "mcp-proxy", "--name", "local", "--", "git", "--version")
	// The version line is plain text, not an MCP response. It must not reach a client.
	if strings.Contains(out, "git version") {
		t.Fatal("non-RPC output forwarded")
	}
	t.Setenv("PATH", t.TempDir())
	_, diag := callCLI(t, 1, "", "mcp-proxy", "--sandbox", "--allow-host", "test.invalid", "--", "fence-missing-program")
	if runtime.GOOS != "darwin" && !strings.Contains(diag, "Direct connections") {
		t.Error("missing proxy limitations")
	}
	if runtime.GOOS == "windows" && !strings.Contains(diag, "Windows Job Object") {
		t.Error("missing Job Object limitations")
	}
}
