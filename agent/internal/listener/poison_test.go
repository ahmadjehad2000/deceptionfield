package listener

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// responder answers every question it gets the way Responder does: LLMNR and
// mDNS with an A record, NetBIOS with a positive name query response, each
// naming answer as the address.
func responder(t *testing.T, answer net.IP) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			var out []byte
			switch {
			case q[2] == 0x01 && q[3] == 0x10: // NetBIOS: Responder's NBT_Ans, the name copied from the question
				out = append(q[:2:2], 0x85, 0, 0, 0, 0, 1, 0, 0, 0, 0)
				out = append(out, q[12:46]...)
				out = append(out, 0, 0x20, 0, 1, 0, 0, 0, 0xa5, 0, 6, 0, 0)
				out = append(out, answer.To4()...)
			case binary.BigEndian.Uint16(q) == 0: // mDNS: Responder's MDNS_Ans
				name := q[12 : n-4]
				out = append([]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0}, name...)
				out = append(out, 0, 1, 0, 1, 0, 0, 0, 0x78, 0, 4)
				out = append(out, answer.To4()...)
			default: // LLMNR: Responder's LLMNR_Ans, the question and then the answer
				name := q[12 : n-4]
				out = append(q[:2:2], 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0)
				out = append(out, name...)
				out = append(out, 0, 1, 0, 1)
				out = append(out, name...)
				out = append(out, 0, 1, 0, 1, 0, 0, 0, 0x1e, 0, 4)
				out = append(out, answer.To4()...)
			}
			c.WriteToUDP(out, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func watch(to *net.UDPAddr, inDNS ...string) func(*Engine) {
	return func(e *Engine) {
		e.timing.poisonFirst, e.timing.poisonEvery, e.timing.poisonListen = 0, time.Hour, 500*time.Millisecond
		e.poisonTest = func(w *poisonWatch) {
			w.listenMC = false
			w.targets = func() (*net.UDPAddr, *net.UDPAddr, []*net.UDPAddr) {
				if to == nil {
					return nil, nil, nil
				}
				return to, to, []*net.UDPAddr{to}
			}
			w.resolves = func(name string) bool {
				for _, n := range inDNS {
					if n == name {
						return true
					}
				}
				return false
			}
		}
	}
}

func poisonManifest(names ...string) *wire.Manifest {
	return &wire.Manifest{SchemaVersion: 1, Listeners: []wire.Listener{
		{ID: "watch", Protocol: PoisonWatchProtocol, Names: names}}}
}

func TestAPoisonerAnswersEveryBaitNameOverEveryProtocol(t *testing.T) {
	to := responder(t, net.IPv4(10, 20, 4, 66))
	e, rec := start(t, poisonManifest("FS-BACKUP02", "printsrv"), 3, func(e *Engine) {
		e.SetCapture(2, "standard")
	}, watch(to))
	got := map[string]wire.Event{}
	for len(got) < 6 {
		ev := rec.next(t)
		f := ev.Detail.Stream.Facts
		got[f["protocol"]+" "+f["name"]] = ev
	}
	for _, key := range []string{"llmnr FS-BACKUP02", "nbns FS-BACKUP02", "mdns FS-BACKUP02", "llmnr printsrv",
		"nbns printsrv", "mdns printsrv"} {
		ev, ok := got[key]
		if !ok {
			t.Fatalf("no answer for %s: %v", key, got)
		}
		if ev.Listener != "watch" || ev.Action != "query" || ev.Outcome != "answered" || ev.Peer != "127.0.0.1" ||
			ev.Placement != nil || ev.Detail.V != 2 || ev.Detail.Stream.Facts["answer"] != "10.20.4.66" {
			t.Fatalf("%s: %+v %+v", key, ev, ev.Detail.Stream)
		}
	}
	time.Sleep(700 * time.Millisecond)
	if rec.count() != 6 {
		t.Fatalf("one event per protocol and name, got %d", rec.count())
	}
	if _, ok := e.Reached()["watch"]; !ok {
		t.Fatal("an answer counts as the listener being reached")
	}
}

func TestAQuietLANAndANameInDNSRaiseNothing(t *testing.T) {
	quiet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	e, rec := start(t, poisonManifest("FS-BACKUP02", "intranet"), 1, watch(quiet.LocalAddr().(*net.UDPAddr), "intranet"))
	// A deadline, not a wait: under a loaded test run the first question can take seconds.
	quiet.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1500)
	var asked []string
	for len(asked) < 3 {
		n, _, err := quiet.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("questions asked: %v (%v)", asked, err)
		}
		asked = append(asked, string(buf[:n]))
	}
	for _, q := range asked {
		if strings.Contains(strings.ToLower(q), "intranet") {
			t.Fatal("a name DNS resolves is never asked for")
		}
	}
	time.Sleep(800 * time.Millisecond)
	if rec.count() != 0 {
		t.Fatalf("nobody answered, yet %d events", rec.count())
	}
	st := e.Reconcile(poisonManifest("FS-BACKUP02", "intranet"), 1)["watch"]
	if !st.Ready || st.Port != nil || st.Reason != "Not asked: intranet" {
		t.Fatalf("state %+v", st)
	}
}

func TestAnswersThatAreNotForTheQuestionAreIgnored(t *testing.T) {
	asked := []question{{"llmnr", "FS", 7, 30}, {"nbns", "FS", 9, 50}, {"mdns", "FS", 0, 30}}
	other := dnsQuery(7, "other", false)
	other[2] |= 0x80
	if _, _, ok := matchAnswer(asked, other); ok {
		t.Fatal("an answer without an A record for the name")
	}
	if _, _, ok := matchAnswer(asked, dnsQuery(7, "FS", false)); ok {
		t.Fatal("a question is not an answer")
	}
	if _, _, ok := matchAnswer(asked, []byte{0, 9, 0x85, 3, 0, 0, 0, 1}); ok {
		t.Fatal("short or negative NetBIOS response")
	}
	// A compression loop never hangs.
	loop := []byte{0, 7, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12}
	if _, _, ok := matchAnswer(asked, loop); ok {
		t.Fatal("loop")
	}
	if got := string(nbnsName("fs")[1:5]); got != "EGFD" {
		t.Fatalf("first-level encoding: %q", got)
	}
}

func TestDecoyHostsAreUnsupportedWhereTheyCannotBeServed(t *testing.T) {
	e, _ := start(t, &wire.Manifest{SchemaVersion: 1}, 1)
	st := e.Reconcile(&wire.Manifest{SchemaVersion: 1, Listeners: []wire.Listener{
		{ID: "hosts", Protocol: DecoyHostProtocol, Addresses: []string{"10.0.0.9"}}}}, 1)["hosts"]
	if _, served := hostedKinds[DecoyHostProtocol]; !served && st.Reason != reasonUnsupported {
		t.Fatalf("decoy hosts where they cannot be served: %+v", st)
	}
}

// The watch is made first and given its plan after. However long that takes,
// the first round is about the plan: it does not pass over an empty one and
// leave the names unasked until the next.
func TestTheFirstRoundWaitsForThePlan(t *testing.T) {
	quiet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	e, _ := start(t, &wire.Manifest{SchemaVersion: 1}, 1, watch(quiet.LocalAddr().(*net.UDPAddr)))
	never := newPoisonWatch(e, "never")
	w := newPoisonWatch(e, "watch")
	time.Sleep(50 * time.Millisecond)
	w.apply(&plan{revision: 1, listener: poisonManifest("FS-BACKUP02").Listeners[0]})
	defer w.close()
	quiet.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := quiet.ReadFromUDP(make([]byte, 1500)); err != nil {
		t.Errorf("nothing was asked in the first round: %v", err)
	}
	done := make(chan struct{})
	go func() { never.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("a watch that never had a plan does not end")
	}
}
