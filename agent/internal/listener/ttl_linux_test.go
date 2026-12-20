package listener

import (
	"net"
	"syscall"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func socketTTL(t *testing.T, ln net.Listener) int {
	t.Helper()
	raw, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var ttl int
	var gerr error
	raw.Control(func(fd uintptr) { ttl, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL) })
	if gerr == syscall.EOPNOTSUPP || gerr == syscall.ENOPROTOOPT {
		t.Skipf("this kernel does not report a socket's TTL: %v", gerr)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return ttl
}

func TestWindowsDecoysAnswerWithAWindowsTTL(t *testing.T) {
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{
		{ID: "smb", Protocol: "smb", Port: intPtr(0)}, {ID: "redis", Protocol: "redis", Port: intPtr(0)}}}
	e, _ := start(t, m, 1)
	e.mu.Lock()
	smb, redis := e.servers["smb"].ln, e.servers["redis"].ln
	e.mu.Unlock()
	if got := socketTTL(t, smb); got != 128 {
		t.Fatalf("smb TTL %d", got)
	}
	if got := socketTTL(t, redis); got != 64 {
		t.Fatalf("redis TTL %d", got)
	}
}
