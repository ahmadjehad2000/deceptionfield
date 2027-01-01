package apart

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// takenOver is where the agent of the test below may listen: the decoys'
// process it starts is in an intruder's hands.
const (
	takenOver = "127.0.0.2"
	elsewhere = "127.0.0.3:47193" // another machine's service
)

// intrude does what somebody would who runs code in the decoys' process.
func intrude() {
	time.Sleep(1500 * time.Millisecond) // By now it has no rights and serves the plan.
	say := func(what string, err error) { fmt.Fprintf(os.Stderr, "intruder %s: %v\n", what, err) }
	// From many threads: a limit on one of them is none.
	var all sync.WaitGroup
	for range 20 {
		all.Add(1)
		go func() {
			defer all.Done()
			if c, err := net.DialTimeout("tcp", elsewhere, time.Second); err == nil {
				c.Close()
				say("thread", nil)
			}
		}()
	}
	all.Wait()
	_, err := net.DialTimeout("tcp", elsewhere, time.Second)
	say("dial", err)
	_, err = net.Listen("tcp", "127.0.0.2:0")
	say("listen", err)
	_, err = net.Dial("udp", elsewhere)
	say("udp", err)
	_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	say("pair", err)
	const ioUringSetup = 425
	var params [120]byte
	_, _, errno := syscall.Syscall(ioUringSetup, 1, uintptr(unsafe.Pointer(&params[0])), 0)
	say("ring", errno)
	// The decoy's own socket, turned round: closed for listening, it can dial.
	for fd := 3; fd < 64; fd++ {
		if on, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN); err != nil || on != 1 {
			continue
		}
		var to syscall.Sockaddr = &syscall.SockaddrInet4{Port: 47193, Addr: [4]byte{127, 0, 0, 3}}
		if own, _ := syscall.Getsockname(fd); own != nil {
			if _, six := own.(*syscall.SockaddrInet6); six {
				to = &syscall.SockaddrInet6{Port: 47193, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 3}}
			}
		}
		syscall.SetNonblock(fd, false)
		syscall.Shutdown(fd, syscall.SHUT_RD)
		const fastOpen = 0x20000000
		say("turned sendto", syscall.Sendto(fd, []byte("hello"), fastOpen, to))
		say("turned sendmsg", syscall.Sendmsg(fd, []byte("hello"), nil, to, fastOpen))
		say("turned connect", syscall.Connect(fd, to))
		break
	}
	say("done", nil)
}

type held struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (h *held) Write(b []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.b.Write(b)
}

func (h *held) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.b.String()
}

func TestADecoyTakenOverCannotOpenConnections(t *testing.T) {
	victim, err := net.Listen("tcp", elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	var mu sync.Mutex
	reached := 0
	go func() {
		for {
			c, err := victim.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			reached++
			mu.Unlock()
			c.Close()
		}
	}()
	said := &held{}
	log.SetOutput(said)
	defer log.SetOutput(os.Stderr)
	r, _ := remoteAt(t, takenOver)
	if r.Open() != "" {
		t.Errorf("it may open connections: %s", r.Open())
	}
	port := freePort(t)
	states := r.Reconcile(&wire.Manifest{Listeners: []wire.Listener{{ID: "cache", Protocol: "redis", Port: &port}}}, 1)
	if states["cache"].Reason != "" {
		t.Fatalf("%+v", states)
	}
	eventually(t, "the intruder did not finish", func() bool { return strings.Contains(said.String(), "intruder done") })
	out := said.String()
	for _, try := range []string{"dial", "listen", "udp", "pair", "ring", "turned sendto", "turned sendmsg", "turned connect"} {
		_, got, found := strings.Cut(out, "intruder "+try+": ")
		got, _, _ = strings.Cut(got, "\n")
		if !found || !strings.Contains(got, "operation not permitted") {
			t.Errorf("%s: %q", try, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if reached > 0 || strings.Contains(out, "intruder thread") {
		t.Errorf("%d connections reached the other machine", reached)
	}
}
