//go:build !linux

package sandbox

import "fmt"

// ApplyLandlockAndExec is only supported on Linux.
func ApplyLandlockAndExec(_, _ string, _ []string) error {
	return fmt.Errorf("landlock is only supported on Linux")
}
