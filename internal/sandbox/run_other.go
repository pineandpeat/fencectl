//go:build !darwin && !linux

package sandbox

import (
	"context"
	"fmt"
	"io"
	"runtime"
)

func detectLinuxBackend() string { return "none" }

func runPlatform(_ context.Context, _ Options, _ []string, _ io.Reader, _, _ io.Writer) (Result, error) {
	return Result{
		Backend:  "unsupported-" + runtime.GOOS,
		ExitCode: 2,
	}, fmt.Errorf("OS kernel sandbox is currently supported on macOS (Seatbelt) and Linux (bwrap/Landlock); %s is not yet supported (fail-closed)", runtime.GOOS)
}
