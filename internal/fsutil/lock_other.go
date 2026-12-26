//go:build !unix && !windows

package fsutil

// LockFile is a no-op fallback on non-Unix platforms.
func LockFile(_ string) (func(), error) {
	return func() {}, nil
}
