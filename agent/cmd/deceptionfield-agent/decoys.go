package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// decoys serves protocol decoys for the Docker sensor (deceptionfield/
// sensor.py), so that both run one implementation. It reads one plan per
// line on standard input and writes, one per line on standard output, each
// plan's listener states and every event. It exits when standard input ends.
//
// A plan: {"manifest": {...}, "revision": 7, "detail": 2, "capture": "research",
//
//	"persona": {"seed": "...", "domain": "ACME"}}
//
// Out: {"states": {"smb": {...}}, "persona": {...}} and {"event": {...}}
func decoys(args []string) error {
	fs := flags("decoys")
	bind := fs.String("bind", "0.0.0.0", "address to bind the decoys on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var mu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	write := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		out.Encode(v)
	}
	engine := listener.New(*bind, func(ev wire.Event) { write(map[string]any{"event": ev}) })
	defer engine.Close()
	engine.SetShared(true) // The Docker sensor is behind a proxy: every visitor has its address.
	var seeded wire.PersonaSeed
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64<<10), 1<<20)
	for in.Scan() {
		var plan struct {
			Manifest *wire.Manifest    `json:"manifest"`
			Revision int               `json:"revision"`
			Detail   int               `json:"detail"`
			Capture  string            `json:"capture"`
			Persona  *wire.PersonaSeed `json:"persona"`
			Replay   bool              `json:"replay"`
		}
		if err := json.Unmarshal(in.Bytes(), &plan); err != nil {
			fmt.Fprintln(os.Stderr, "decoys: plan outside contract")
			continue
		}
		engine.SetDetail(plan.Detail >= 1)
		engine.SetCapture(plan.Detail, plan.Capture)
		engine.SetReplay(plan.Replay)
		if plan.Persona != nil && plan.Persona.Seed != "" && *plan.Persona != seeded {
			seeded = *plan.Persona
			engine.SetPersona(listener.NewPersona(listener.SeedFrom(seeded.Seed), seeded.Domain, time.Now()))
		}
		write(map[string]any{"states": engine.Reconcile(plan.Manifest, plan.Revision), "persona": engine.Persona().Summary()})
	}
	return in.Err()
}
