//go:build !linux && !windows

package main

import "fmt"

// statfsPath is unimplemented on this platform; add darwin/bsd support if needed.
func statfsPath(path string) (total, free uint64, err error) {
	return 0, 0, fmt.Errorf("statfs not supported on this platform (path=%s)", path)
}
