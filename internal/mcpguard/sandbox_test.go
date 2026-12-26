package mcpguard_test

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/cli"
	"github.com/pineandpeat/fencectl/internal/mcpguard"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/sandbox"
)

// Landlock starts the current executable with the private child command.
// In a Go test the current executable is the test binary. Route only that
// invocation to the real CLI so it cannot start the test suite again.
func TestMain(m *testing.M) {
	if runtime.GOOS == "linux" && len(os.Args) > 1 && os.Args[1] == "__landlock-exec" {
		os.Exit(cli.Run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func TestProxyRunWithSandbox(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("OS kernel sandbox E2E requires Linux or macOS")
	}
	if runtime.GOOS == "linux" && sandbox.BackendName() == "linux-unsupported" {
		t.Skip("no Linux bwrap or Landlock backend available")
	}

	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	p := &mcpguard.Proxy{
		ServerKey: "sandboxed-echo",
		Engine:    eng,
		Sandbox: &sandbox.Options{
			WorkspaceRoot: ws,
		},
	}

	// Minimal stdio MCP responder: reads one JSON-RPC line and prints a benign JSON-RPC result.
	req := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	var out, errBuf bytes.Buffer
	err = p.Run(context.Background(), strings.NewReader(req), &out, &errBuf, []string{
		"sh", "-c", `read line; printf '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n'`,
	})
	if err != nil {
		t.Fatalf("sandboxed mcp proxy failed (backend=%s, stderr=%s): %v", sandbox.BackendName(), errBuf.String(), err)
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("expected proxied JSON-RPC response, got: %q", out.String())
	}
}
