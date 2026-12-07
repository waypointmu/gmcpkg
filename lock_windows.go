package gmcpkg

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32     = syscall.NewLazyDLL("kernel32.dll")
	lockFileEx   = kernel32.NewProc("LockFileEx")
	unlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const exclusiveLock = 2

func lockFile(f *os.File) error {
	var o syscall.Overlapped
	if r, _, err := lockFileEx.Call(f.Fd(), exclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(&o))); r == 0 {
		return err
	}
	return nil
}

func unlockFile(f *os.File) error {
	var o syscall.Overlapped
	if r, _, err := unlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&o))); r == 0 {
		return err
	}
	return nil
}
