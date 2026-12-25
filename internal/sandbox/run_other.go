//go:build !darwin && !linux && !windows

package sandbox

import (
	"context"
	"fmt"
	"runtime"
)

func detectLinuxBackend() string { return "none" }

func preparePlatform(_ context.Context, _ Options, _ []string) (*PreparedCommand, error) {
	return nil, fmt.Errorf("OS kernel sandbox is supported on macOS (Seatbelt), Linux (bwrap/Landlock+seccomp), and Windows (Win32 Job Object); %s is not yet supported (fail-closed)", runtime.GOOS)
}
