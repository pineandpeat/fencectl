//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

// LockFile locks the same sidecar as the Unix implementation. File handles
// are synchronous, so LockFileEx waits for the current writer to finish.
func LockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	const exclusive = 2
	var offset syscall.Overlapped
	ok, _, why := lockFileEx.Call(f.Fd(), exclusive, 0, 1, 0, uintptr(unsafe.Pointer(&offset)))
	if ok == 0 {
		_ = f.Close()
		return nil, why
	}
	return func() { _ = f.Close() }, nil
}
