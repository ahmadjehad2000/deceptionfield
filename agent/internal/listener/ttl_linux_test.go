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

// A server that is given a Windows answers as one on every port of its own,
// from the moment it is given it.
func TestAWindowsServerHasItsTTLOnEveryPort(t *testing.T) {
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{
		{ID: "db", Protocol: "mysql", Port: intPtr(freePort(t))}, {ID: "other", Protocol: "mysql", Port: intPtr(freePort(t))}}}
	e, _ := start(t, m, 1)
	ttl := func(key string) int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return socketTTL(t, e.servers[key].ln)
	}
	if got := ttl("db"); got != 64 {
		t.Fatalf("TTL %d before", got)
	}
	next := *m
	next.Identities = []wire.Identity{{ID: "files", Listeners: []string{"db"}, OS: "windows-2022"}}
	for id, st := range e.Reconcile(&next, 2) {
		if !st.Ready {
			t.Fatalf("%s: %+v", id, st)
		}
	}
	if db, other := ttl("db"), ttl("other"); db != 128 || other != 64 {
		t.Fatalf("the Windows server answers with %d, the other with %d", db, other)
	}
}
