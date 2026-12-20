//go:build !linux && !darwin && !windows

package listener

func setTTL(fd uintptr, ttl int) {}
