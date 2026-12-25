//go:build linux

package sandbox

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	prSetSeccomp      = 22
	seccompModeFilter = 2
)

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *SockFilter
}

// ApplySeccompFilter installs fencectl's pure-Go seccomp-bpf syscall deny-list onto
// the current Linux process (requires PR_SET_NO_NEW_PRIVS already set).
func ApplySeccompFilter() error {
	prog, err := BuildSeccompBPF(runtime.GOARCH)
	if err != nil {
		// Gracefully skip on exotic architectures without breaking Landlock confinement.
		return nil
	}
	fprog := sockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_PRCTL,
		prSetSeccomp,
		seccompModeFilter,
		uintptr(unsafe.Pointer(&fprog)),
		0, 0, 0,
	); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", errno)
	}
	return nil
}
