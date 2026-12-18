//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceExW = kernel32.NewProc("GetDiskFreeSpaceExW")
)

// statfsPath returns total and free bytes for the volume containing path,
// via GetDiskFreeSpaceExW (works for drive roots and folders alike).
func statfsPath(path string) (total, free uint64, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var freeAvail, totalBytes, totalFree uint64
	// Use LazyProc.Call, not syscall.Syscall: the latter is deprecated in
	// go1.27 and its second parameter is an argument COUNT, so passing the
	// path pointer there made the runtime read n > len(args) and panic.
	r1, _, e := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r1 == 0 {
		if e == nil {
			e = syscall.Errno(1) // generic failure
		}
		return 0, 0, fmt.Errorf("GetDiskFreeSpaceExW(%s): %w", path, e)
	}
	return totalBytes, freeAvail, nil
}
