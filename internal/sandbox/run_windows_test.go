//go:build windows

package sandbox

import (
	"context"
	"strings"
	"testing"
)

func TestWindowsJobObjectSandboxRunsIsolatedChild(t *testing.T) {
	if got := BackendName(); got != "windows-jobobject" {
		t.Fatalf("expected BackendName=windows-jobobject, got %q", got)
	}
	ws := t.TempDir()
	res, stdout, stderr, err := RunCaptured(context.Background(), Options{
		WorkspaceRoot: ws,
	}, []string{"cmd", "/c", "echo fencectl-win-ok"})
	if err != nil {
		t.Fatalf("Windows sandbox run failed (stderr=%s): %v", stderr, err)
	}
	if res.Backend != "windows-jobobject" || res.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v (stderr=%s)", res, stderr)
	}
	if !strings.Contains(stdout, "fencectl-win-ok") {
		t.Fatalf("expected stdout 'fencectl-win-ok', got %q", stdout)
	}
}
