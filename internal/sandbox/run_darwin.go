//go:build darwin

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

func detectLinuxBackend() string { return "none" }

func preparePlatform(ctx context.Context, opts Options, argv []string) (*PreparedCommand, error) {
	sandboxExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return nil, fmt.Errorf("macOS sandbox-exec not found in PATH: %w", err)
	}

	var cleanup func()
	// Provision a dedicated per-invocation temporary directory so the sandbox never grants
	// broad write access to shared /tmp or /private/var/folders.
	if opts.TempDir == "" {
		tmpDir, err := os.MkdirTemp("", "fencectl-sb-*")
		if err != nil {
			return nil, fmt.Errorf("create sandbox temp dir: %w", err)
		}
		cleanup = func() { _ = os.RemoveAll(tmpDir) }
		if realTmp, err := resolveRealPath(tmpDir); err == nil {
			opts.TempDir = realTmp
		} else {
			opts.TempDir = tmpDir
		}
	}

	profile := BuildSeatbeltProfile(opts)
	args := make([]string, 0, len(argv)+2)
	args = append(args, "-p", profile)
	args = append(args, argv...)

	cmd := exec.CommandContext(ctx, sandboxExec, args...)
	cmd.Env = buildSandboxEnv(os.Environ(), opts.TempDir, opts.NoNet, opts.EgressProxyAddr)
	return &PreparedCommand{
		Cmd:     cmd,
		Backend: "macos-seatbelt",
		Cleanup: cleanup,
	}, nil
}
