//go:build unix

package main

import "syscall"

// disableCoreDumpsBestEffort sets RLIMIT_CORE Cur=0 so accidental process crashes
// do not spill in-memory decrypted commercial Cartridge payloads into core files on disk.
func disableCoreDumpsBestEffort() {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		return
	}
	lim.Cur = 0
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &lim)
}
