//go:build linux

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// statfsPath returns total and available bytes for the filesystem holding path.
// Uses Bavail (unprivileged available), matching `df` semantics. Bsize is the
// fragment size on all Linux architectures we target (amd64/arm64 Statfs_t
// exposes no Fragsize; glibc's statvfs also falls back bsize==fragsize).
func statfsPath(path string) (total, free uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	frags := uint64(st.Bsize)
	return st.Blocks * frags, st.Bavail * frags, nil
}
