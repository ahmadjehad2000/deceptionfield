package listener

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// What moves on a real host: free memory and the load. A host whose
// /proc/meminfo reads the same twice is a decoy. Both are computed from the
// time and the persona, so that every command and every session says the same
// at one moment, and nothing has to run for it.

// wave is a value between -1 and 1 that drifts over minutes and trembles from
// one step to the next, the persona's own.
func (p *Persona) wave(name string, at time.Time, step time.Duration) float64 {
	d := p.stream("wave/" + name)
	t := float64(at.UnixMilli()) / 1000
	v := 0.0
	for _, period := range []float64{float64(3600 + d.n(7200)), float64(300 + d.n(500)), float64(40 + d.n(50))} {
		v += math.Sin(2*math.Pi*(t/period+float64(d.n(1000))/1000)) / 4
	}
	tremble := p.stream(fmt.Sprintf("wave/%s/%d", name, at.UnixMilli()/step.Milliseconds()))
	return v + float64(tremble.n(2001)-1000)/4000
}

// memory is how the host's memory is used at one moment, in kB.
type memory struct{ total, free, available, buffers, cached, shared, used int }

func (p *Persona) memoryAt(at time.Time) memory {
	m := memory{total: p.memoryKB()}
	swing := int(p.wave("memory", at, 100*time.Millisecond) * float64(m.total) / 50)
	m.free = m.total/6 + swing
	m.buffers = m.total / 40
	m.cached = m.total*4/10 - swing/3
	m.shared = m.total / 90
	m.available = m.free + m.buffers + m.cached - m.shared
	m.used = m.total - m.free - m.buffers - m.cached
	return m
}

func (m memory) proc() string {
	return fmt.Sprintf("MemTotal:       %8d kB\nMemFree:        %8d kB\nMemAvailable:   %8d kB\nBuffers:        %8d kB\nCached:         %8d kB\n"+
		"SwapCached:            0 kB\nShmem:          %8d kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
		m.total, m.free, m.available, m.buffers, m.cached, m.shared)
}

// loadAt is /proc/loadavg at one moment. The kernel counts every five seconds.
func (p *Persona) loadAt(at time.Time, last int) string {
	d := p.stream("load")
	base := 4 + d.n(14)
	now := base + 3 + int(p.wave("load", at, 5*time.Second)*float64(base))
	five := base + 1 + int(p.wave("load", at.Truncate(time.Minute), time.Minute)*float64(base)/2)
	return fmt.Sprintf("0.%02d 0.%02d 0.%02d %d/%d %d\n", max(now, 0), max(five, 0), base, 1+int(at.Unix()/7%2), 140+d.n(200)+int(at.Unix()/11%4), last)
}

// moves brings the files of /proc that never stand still up to now.
func (sh *fakeShell) moves() {
	now := time.Now().UTC()
	up := now.Sub(sh.p.bootedAt()).Seconds()
	for name, text := range map[string]string{
		"/proc/meminfo": sh.p.memoryAt(now).proc(),
		"/proc/loadavg": sh.p.loadAt(now, sh.pid()),
		"/proc/uptime":  fmt.Sprintf("%.2f %.2f\n", up, up*float64(sh.p.cores())*0.93),
	} {
		sh.fs[name] = &shellFile{data: text, mode: 0o444, owner: "root", at: now}
	}
}

// pid is the number of the newest process: it grows with what is run.
func (sh *fakeShell) pid() int { return sh.p.PIDs[2] + 40 + sh.steps + len(sh.typed) }

// lately is what the host wrote to its logs up to now: a server whose newest
// file is days old is a decoy. host is its name.
func (p *Persona) lately(host string, now time.Time) string {
	d := p.stream("lately")
	minute, pid := d.n(50), p.PIDs[1]
	var b strings.Builder
	for h := 9; h >= 0; h-- {
		at := now.Truncate(time.Hour).Add(-time.Duration(h) * time.Hour)
		for _, line := range []struct {
			minute int
			text   string
		}{{17, "CRON[%d]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)"}, {17 + minute%40, "systemd[1]: Starting Cleanup of Temporary Directories..."}} {
			if when := at.Add(time.Duration(line.minute)*time.Minute + time.Duration(1+d.n(3))*time.Second); when.Before(now) {
				text := line.text
				if strings.Contains(text, "%d") {
					text = fmt.Sprintf(text, pid+int(when.Unix()/3600%900)*3)
				}
				fmt.Fprintf(&b, "%s %s %s\n", when.Format("Jan _2 15:04:05"), host, text)
			}
		}
	}
	return b.String()
}

// lastLine is when a log's newest line was written: no later than now.
func lastLine(log string, now time.Time) time.Time {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	last := lines[len(lines)-1]
	if len(last) < 15 {
		return now
	}
	at, err := time.Parse("2006 Jan _2 15:04:05", now.Format("2006 ")+last[:15])
	if err != nil {
		return now
	}
	if at.After(now) { // Written last year.
		at = at.AddDate(-1, 0, 0)
	}
	return at
}
