//go:build !windows && !unix

package review

import "os"

func singleLink(_ *os.File, _ os.FileInfo) bool { return false }
