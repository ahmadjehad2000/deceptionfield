package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"log"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// maxUpload is the most gzip bytes one upload carries: base64 in JSON keeps
// it inside the manager's 512 KB request limit. A longer conversation is cut,
// keeping its first packets.
const maxUpload = 360 << 10

// captureRetries is how often a slice is offered while its event is not yet
// stored on the manager (404), a retryWait apart.
const (
	captureRetries = 3
	retryWait      = 30 * time.Second
	maxJobs        = 64
)

// slicer cuts the packets around each decoy event out of the capture and
// uploads them, once per conversation per window, within the daily budget.
type slicer struct {
	capture *pcap.Capture
	now     func() time.Time

	mu       sync.Mutex
	settings *wire.PacketCapture
	ports    map[string]uint16 // Listener id -> port.
	jobs     []job
	last     map[string]time.Time // peer|port -> end of the last window sliced.
	day      string
	sent     int
}

type job struct {
	event string
	peer  netip.Addr
	port  uint16
	at    time.Time
	due   time.Time
	tries int
}

func newSlicer(c *pcap.Capture) *slicer {
	return &slicer{capture: c, now: time.Now, ports: map[string]uint16{}, last: map[string]time.Time{}}
}

// apply takes the manager's settings and the plan's listeners: the decoy
// ports the capture filters on.
func (s *slicer) apply(settings *wire.PacketCapture, m *wire.Manifest) {
	ports := map[string]uint16{}
	var list []uint16
	seen := map[uint16]bool{}
	if m != nil {
		for _, l := range m.Listeners {
			if l.Port == nil || *l.Port <= 0 || *l.Port > 65535 {
				continue
			}
			port := uint16(*l.Port)
			ports[l.ID] = port
			if !seen[port] {
				seen[port] = true
				list = append(list, port)
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
	s.mu.Lock()
	s.settings, s.ports = settings, ports
	s.mu.Unlock()
	if settings == nil {
		s.capture.Apply(pcap.Settings{}, nil)
		return
	}
	s.capture.Apply(pcap.Settings{Enabled: true, Snaplen: uint32(settings.Snaplen), RingMB: settings.RingMB,
		Before: time.Duration(settings.BeforeS) * time.Second, After: time.Duration(settings.AfterS) * time.Second}, list)
}

// observe schedules a slice for a decoy event, after the capture window.
func (s *slicer) observe(ev wire.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	port, ok := s.ports[ev.Listener]
	if s.settings == nil || !ok {
		return
	}
	peer, err := netip.ParseAddr(ev.Peer)
	if err != nil {
		return
	}
	key := netip.AddrPortFrom(peer, port).String()
	if end, ok := s.last[key]; ok && ev.Observed.Before(end) {
		return // The slice already queued covers it.
	}
	after := time.Duration(s.settings.AfterS) * time.Second
	s.last[key] = ev.Observed.Add(after)
	if len(s.jobs) < maxJobs {
		s.jobs = append(s.jobs, job{event: ev.ID, peer: peer, port: port, at: ev.Observed, due: s.now().Add(after)})
	}
}

// due takes the jobs whose window has closed.
func (s *slicer) due() []job {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var ready, rest []job
	for _, j := range s.jobs {
		if !j.due.After(now) {
			ready = append(ready, j)
		} else {
			rest = append(rest, j)
		}
	}
	s.jobs = rest
	return ready
}

func (s *slicer) requeue(j job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.jobs) < maxJobs {
		j.tries++
		j.due = s.now().Add(retryWait)
		s.jobs = append(s.jobs, j)
	}
}

// budget reserves n bytes of today's upload budget.
func (s *slicer) budget(n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings == nil {
		return false
	}
	if day := s.now().UTC().Format("2006-01-02"); day != s.day {
		s.day, s.sent = day, 0
	}
	if s.sent+n > s.settings.DailyMB<<20 {
		return false
	}
	s.sent += n
	return true
}

// ship uploads the slices that are due.
func (s *slicer) ship(ctx context.Context, client *wire.Client, credential string) {
	for _, j := range s.due() {
		packets, err := s.capture.Packets(j.peer, j.port, j.at)
		if err != nil {
			log.Printf("agent: packet capture slice: %v", err)
			continue
		}
		data, n := fit(packets, s.capture.Snaplen())
		if n == 0 {
			continue
		}
		if !s.budget(len(data)) {
			log.Printf("agent: packet capture of %d bytes is over today's budget; not sent", len(data))
			continue
		}
		up := wire.CaptureUpload{Event: j.event, Backend: s.capture.Status().Backend, Packets: n, Data: data}
		switch err := client.Capture(ctx, credential, up); {
		case err == nil:
		case errors.Is(err, wire.ErrMissing) && j.tries < captureRetries:
			s.requeue(j)
		default:
			log.Printf("agent: packet capture upload: %v", err)
		}
	}
}

// fit is the gzip of the pcapng of as many of packets, first ones first, as
// fit in maxUpload, and how many that is.
func fit(packets []pcap.Packet, snaplen uint32) ([]byte, int) {
	for n := len(packets); n > 0; n /= 2 {
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
		w.Write(pcap.Write(packets[:n], snaplen))
		w.Close()
		if gz.Len() <= maxUpload {
			return gz.Bytes(), n
		}
	}
	return nil, 0
}

// health is the capture block of the health report.
func (s *slicer) health() *wire.CaptureHealth {
	st := s.capture.Status()
	return &wire.CaptureHealth{Backend: st.Backend, Available: st.Available, Enabled: st.Enabled, State: st.State,
		Packets: st.Packets, Dropped: st.Dropped, RingBytes: st.RingBytes, LastError: st.LastError}
}
