//go:build windows

package clm

// syscallUmask does nothing on Windows, which has no umask.
func syscallUmask(int) int { return 0 }
