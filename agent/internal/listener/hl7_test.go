package listener

import (
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func hl7Reply(t *testing.T, banner, version string) []string {
	t.Helper()
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "decoy", Protocol: "hl7", Port: intPtr(0), Banner: banner}}}
	e, _ := start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "standard") })
	got := exchange(t, e.addr("decoy"), "\x0bMSH|^~\\&|SCAN|PROBE|X|Y|20200101||ADT^A01|MSG7|T|"+version+"\r\x1c\r")
	return strings.Split(strings.Trim(strings.Split(got, "\r")[0], "\x0b"), "|")
}

// An acknowledgement comes from the application and facility the plan names,
// else the persona's, at the time it is, under its own control number.
func TestHL7AnswersAsAReceiverWould(t *testing.T) {
	before := time.Now().Truncate(time.Second)
	f := hl7Reply(t, "LABGATE|NORTH CLINIC", "2.5")
	if f[2] != "LABGATE" || f[3] != "NORTH CLINIC" || f[4] != "SCAN" || f[5] != "PROBE" {
		t.Fatalf("%q", f)
	}
	at, err := time.ParseInLocation("20060102150405", f[6], time.Local)
	if err != nil || at.Before(before) || at.After(time.Now()) {
		t.Fatalf("dated %q", f[6])
	}
	if f[8] != "ACK^A01^ACK" || f[10] != "T" || f[11] != "2.5" || strings.Contains(f[9], "MSG7") {
		t.Fatalf("%q", f)
	}
	if again := hl7Reply(t, "LABGATE|NORTH CLINIC", "2.2"); again[9] == f[9] || again[8] != "ACK^A01" {
		t.Fatalf("%q after %q", again, f)
	}
	names := map[string]bool{}
	for i := range 40 {
		p := NewPersona(SeedFrom("hl7-"+string(rune('a'+i))), "", time.Now())
		ack := strings.Split(hl7Ack("no such form", p, func(int) string { return "" }, "AR", time.Now()), "|")
		names[ack[2]+"|"+ack[3]] = true
	}
	if len(names) < 20 {
		t.Fatalf("only %d names under 40 personas", len(names))
	}
}
