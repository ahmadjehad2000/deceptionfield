// Package limits is what a machine's owner does not let the manager ask of its
// agent: "limits" in agent.json. Only who may write that file on the machine
// changes them. No manager can, not even one in an intruder's hands.
package limits

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// ErrUnreadable is a "limits" that does not say what is meant. The agent does
// not run with one: it would have to guess what the owner forbids.
var ErrUnreadable = errors.New(`"limits" in agent.json`)

// Reason is why a decoy the manager planned is not served.
const Reason = "This machine's owner does not allow it (limits in agent.json)"

// portsMax bounds the list, which the agent reports.
const portsMax = 100

// Limits of a machine. What is absent is allowed, as it is without any.
type Limits struct {
	// Ports are the only ones a decoy may listen on: "22" or "8000-8999". An
	// empty list allows none.
	Ports *Ports `json:"ports,omitempty"`
	// PacketCapture false: never, whatever the manager switches on.
	PacketCapture *bool `json:"packet_capture,omitempty"`
	// Passwords false: the text of a password tried here never leaves the
	// machine, nor does a session or a file: the level stays "standard".
	Passwords *bool `json:"passwords,omitempty"`
	// WebContent false: no web page that the manager wrote.
	WebContent *bool `json:"web_content,omitempty"`
}

type span struct{ from, to int }

// Ports is a list of ports and spans of ports.
type Ports struct {
	text  []string
	spans []span
}

func (p *Ports) UnmarshalJSON(raw []byte) error {
	var list []any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&list); err != nil || list == nil {
		return errors.New(`ports is a list such as ["22", "8000-8999"]`)
	}
	if len(list) > portsMax {
		return fmt.Errorf("ports lists more than %d", portsMax)
	}
	out := Ports{text: []string{}}
	for _, v := range list {
		text := strings.TrimSpace(fmt.Sprint(v))
		from, to, two := strings.Cut(text, "-")
		if !two {
			to = from
		}
		a, errA := strconv.Atoi(strings.TrimSpace(from))
		b, errB := strconv.Atoi(strings.TrimSpace(to))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			return fmt.Errorf("ports: %.20q is no port and no span of ports", text)
		}
		out.spans = append(out.spans, span{a, b})
		if a == b {
			out.text = append(out.text, strconv.Itoa(a))
		} else {
			out.text = append(out.text, fmt.Sprintf("%d-%d", a, b))
		}
	}
	*p = out
	return nil
}

func (p Ports) MarshalJSON() ([]byte, error) { return json.Marshal(p.text) }

func (p *Ports) has(port int) bool {
	return slices.ContainsFunc(p.spans, func(s span) bool { return s.from <= port && port <= s.to })
}

// UnmarshalJSON takes the keys it knows and no others: one spelled wrong would
// forbid nothing, and nobody would notice.
func (l *Limits) UnmarshalJSON(raw []byte) error {
	type plain Limits
	var out *plain
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&out); err != nil {
		return fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	if out == nil {
		return fmt.Errorf("%w: it is null", ErrUnreadable)
	}
	*l = Limits(*out)
	return nil
}

func no(b *bool) bool { return b != nil && !*b }

// Cut is what is left of a manager's answer, and the decoys of its plan that
// are not served. It leaves d as it was.
func (l *Limits) Cut(d wire.Desired) (wire.Desired, []string) {
	if l == nil {
		return d, nil
	}
	if no(l.PacketCapture) {
		d.PacketCapture = nil
	}
	if no(l.Passwords) {
		d.Capture, d.Replay, d.Uploads, d.Replies = "standard", false, false, false
	}
	if d.Manifest == nil || l.Ports == nil && !no(l.WebContent) {
		return d, nil
	}
	written := map[string]bool{}
	for _, p := range d.Manifest.Placements {
		written[p.Listener] = true
	}
	var refused []string
	m := *d.Manifest
	m.Listeners, m.Placements = nil, nil
	for _, row := range d.Manifest.Listeners {
		web := row.Protocol == "http" || row.Protocol == "https"
		if l.Ports != nil && row.Port != nil && !l.Ports.has(*row.Port) || no(l.WebContent) && web && written[row.ID] {
			refused = append(refused, row.ID)
			continue
		}
		m.Listeners = append(m.Listeners, row)
	}
	for _, p := range d.Manifest.Placements {
		if !slices.Contains(refused, p.Listener) {
			m.Placements = append(m.Placements, p)
		}
	}
	if refused == nil {
		return d, nil
	}
	d.Manifest = &m
	return d, refused
}

// Report is what the manager is told of them.
func (l *Limits) Report() wire.Limits {
	out := wire.Limits{PacketCapture: true, Passwords: true, WebContent: true}
	if l != nil {
		out.PacketCapture, out.Passwords, out.WebContent = !no(l.PacketCapture), !no(l.Passwords), !no(l.WebContent)
		if l.Ports != nil {
			out.Ports = &l.Ports.text
		}
	}
	return out
}
