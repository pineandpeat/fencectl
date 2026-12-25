//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

func detectLinuxBackend() string { return "none" }

func runPlatform(ctx context.Context, opts Options, argv []string, stdin io.Reader, stdout, stderr io.Writer) (Result, error) {
	sandboxExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return Result{Backend: "macos-seatbelt", ExitCode: 2}, fmt.Errorf("macOS sandbox-exec not found in PATH: %w", err)
	}

	// Provision a dedicated per-invocation temporary directory so the sandbox never grants
	// broad write access to shared /tmp or /private/var/folders.
	if opts.TempDir == "" {
		tmpDir, err := os.MkdirTemp("", "fencectl-sb-*")
		if err != nil {
			return Result{Backend: "macos-seatbelt", ExitCode: 2}, fmt.Errorf("create sandbox temp dir: %w", err)
		}
		defer os.RemoveAll(tmpDir)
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
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err = cmd.Run()
	if err == nil {
		return Result{Backend: "macos-seatbelt", ExitCode: 0}, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return Result{Backend: "macos-seatbelt", ExitCode: exitErr.ExitCode()}, nil
	}
	return Result{Backend: "macos-seatbelt", ExitCode: 1}, err
}
