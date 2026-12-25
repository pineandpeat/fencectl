//go:build !darwin && !linux

package sandbox

import (
	"context"
	"fmt"
	"runtime"
)

func detectLinuxBackend() string { return "none" }

func preparePlatform(_ context.Context, _ Options, _ []string) (*PreparedCommand, error) {
	return nil, fmt.Errorf("OS kernel sandbox is currently supported on macOS (Seatbelt) and Linux (bwrap/Landlock); %s is not yet supported (fail-closed)", runtime.GOOS)
}
