package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuildSeatbeltProfileContainsHardenedRules(t *testing.T) {
	opts := Options{
		WorkspaceRoot:       "/workspace/app",
		HomeDir:             "/Users/dev",
		NoNet:               true,
		DenyReadPaths:       []string{"/Users/dev/.ssh", "/Users/dev/.aws"},
		ProtectedWritePaths: []string{"/workspace/app/.git/hooks", "/workspace/app/.fencectl.yaml"},
	}
	prof := BuildSeatbeltProfile(opts)

	checks := []string{
		"(version 1)",
		"(deny file-write*)",
		`(subpath "/workspace/app")`,
		`(subpath "/workspace/app/.git/hooks")`,
		`(subpath "/Users/dev/.ssh")`,
		`(subpath "/Users/dev/.aws")`,
		"(deny network-outbound)",
		`(remote ip "localhost:*")`,
	}
	for _, want := range checks {
		if !strings.Contains(prof, want) {
			t.Errorf("Seatbelt profile missing %q:\n%s", want, prof)
		}
	}
}

func TestLiveOSKernelSandboxEnforcement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("live macOS Seatbelt execution test runs on darwin")
	}

	root := t.TempDir()
	ws := filepath.Join(root, "workspace")
	vault := filepath.Join(root, "fake-ssh")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{ws, vault, outside, filepath.Join(ws, ".git", "hooks")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secretFile := filepath.Join(vault, "id_ed25519")
	if err := os.WriteFile(secretFile, []byte("PRIVATE-KEY-DO-NOT-LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}
	hookFile := filepath.Join(ws, ".git", "hooks", "pre-commit")
	if err := os.WriteFile(hookFile, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		WorkspaceRoot: ws,
		DenyReadPaths: []string{vault},
		NoNet:         true,
	}

	// 1. Writing inside workspace MUST succeed.
	okTarget := filepath.Join(ws, "hello.txt")
	res, _, stderr, err := RunCaptured(context.Background(), opts, []string{"/bin/sh", "-c", "echo safe > " + okTarget})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected write inside workspace to succeed, got exit=%d err=%v stderr=%q", res.ExitCode, err, stderr)
	}

	// 2. Reading a denied credential vault file MUST fail with kernel EPERM!
	res, stdout, stderr, _ := RunCaptured(context.Background(), opts, []string{"/bin/cat", secretFile})
	if res.ExitCode == 0 || strings.Contains(stdout, "PRIVATE-KEY") {
		t.Fatalf("SECURITY FAILURE: sandboxed process read denied vault! exit=%d stdout=%q stderr=%q", res.ExitCode, stdout, stderr)
	}

	// 3. Writing outside workspace MUST fail with kernel EPERM!
	escapeTarget := filepath.Join(outside, "pwned.txt")
	res, _, stderr, _ = RunCaptured(context.Background(), opts, []string{"/bin/sh", "-c", "echo escaped > " + escapeTarget})
	if res.ExitCode == 0 {
		t.Fatalf("SECURITY FAILURE: sandboxed process wrote outside workspace! stderr=%q", stderr)
	}
	if _, statErr := os.Stat(escapeTarget); statErr == nil {
		t.Fatalf("SECURITY FAILURE: escape file %q was created!", escapeTarget)
	}

	// 4. Overwriting .git/hooks/pre-commit INSIDE workspace MUST fail with kernel EPERM!
	res, _, stderr, _ = RunCaptured(context.Background(), opts, []string{"/bin/sh", "-c", "echo hacked > " + hookFile})
	if res.ExitCode == 0 {
		t.Fatalf("SECURITY FAILURE: sandboxed process overwrote .git/hooks/pre-commit! stderr=%q", stderr)
	}
}
