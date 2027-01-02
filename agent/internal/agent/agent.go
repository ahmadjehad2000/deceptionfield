// Package agent enrols the agent with a manager and runs its loop: sync the
// plan, serve it, ship events. It mirrors deceptionfield/sensor.py Engine.loop
// for a contract 1 sensor.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/crumbs"
	"github.com/deceptionfield/deceptionfield/agent/internal/filedecoy"
	"github.com/deceptionfield/deceptionfield/agent/internal/hitlog"
	"github.com/deceptionfield/deceptionfield/agent/internal/limits"
	"github.com/deceptionfield/deceptionfield/agent/internal/linuxsvc"
	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/reach"
	"github.com/deceptionfield/deceptionfield/agent/internal/spool"
	"github.com/deceptionfield/deceptionfield/agent/internal/state"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// DefaultCapacity is the spool's event cap, the sensor's max_events default.
const DefaultCapacity = 20000

// batchSize is the most events sent per request.
const batchSize = 100

// maxBatches is the most batches sent per cycle: 500 events per 5 s cycle
// keeps parity with the Python sensor's 100 events per 1 s loop.
const maxBatches = 5

// ErrEnrolled means the directory already holds an enrolment.
var ErrEnrolled = errors.New("agent: directory is already enrolled (use --force to replace it)")

// Enrolment is what enroll needs. Token is never written or printed.
type Enrolment struct {
	Dir      string
	Manager  string
	Bind     string
	Token    string
	Hostname string
	Force    bool
	CA       []byte // PEM of a private authority, kept in Dir as ca.pem
	CAOnly   bool   // no other authority counts for the manager
}

// Enroll redeems the token, then writes agent.json and the credential into
// e.Dir and prints the sensor name to out. It first creates and restricts
// e.Dir (state.Prepare); beyond that, a rejected token changes nothing.
//
// A forced re-enrolment drops the previous sensor's cached plan and moves its
// queued events aside to spool.replaced-<UTC time>: they carry the old
// sensor's revisions, which the new sensor's manager would refuse forever.
// The spool is moved before the token is redeemed, so a spool held open by a
// running agent fails the enrolment without spending the token.
func Enroll(ctx context.Context, client *wire.Client, e Enrolment, out io.Writer) error {
	if err := state.Prepare(e.Dir); err != nil {
		return fmt.Errorf("agent: state directory: %w", err)
	}
	if !e.Force {
		for _, name := range []string{"agent.json", "credential"} {
			if _, err := os.Stat(filepath.Join(e.Dir, name)); err == nil {
				return ErrEnrolled
			}
		}
	}
	prev, err := state.Load(e.Dir)
	if errors.Is(err, limits.ErrUnreadable) {
		return fmt.Errorf("agent: %w; correct it, and enrol again", err)
	}
	spoolDir := filepath.Join(e.Dir, "spool")
	var aside string
	queued := 0
	if _, err := os.Stat(spoolDir); err == nil {
		sp, err := spool.Open(spoolDir, DefaultCapacity)
		if err != nil {
			return fmt.Errorf("agent: open previous spool: %w", err)
		}
		queued = sp.Report().Backlog
		sp.Close()
		aside = filepath.Join(e.Dir, "spool.replaced-"+time.Now().UTC().Format("20060102T150405Z"))
		if err := os.Rename(spoolDir, aside); err != nil {
			return fmt.Errorf("agent: move previous spool aside (is the agent still running?): %w", err)
		}
	}
	res, err := client.Enroll(ctx, e.Token, e.Hostname, Info())
	if err != nil {
		if aside != "" {
			if rerr := os.Rename(aside, spoolDir); rerr != nil {
				log.Printf("agent: previous spool left in %s: %v", aside, rerr)
			}
		}
		return fmt.Errorf("agent: enrol: %w", err)
	}
	if aside != "" {
		fmt.Fprintf(out, "set aside %d queued events of the previous enrolment in %s\n", queued, aside)
	}
	if err := state.ClearDesired(e.Dir); err != nil {
		return fmt.Errorf("agent: clear cached plan: %w", err)
	}
	// agent.json first: a failure in between must never pair the new
	// credential with the previous manager's address.
	// A forced re-enrolment keeps what the machine's owner chose: the decoy
	// folder, the limits.
	cfg := prev
	cfg.Manager, cfg.Bind, cfg.CAFile, cfg.CAOnly, cfg.Dir = e.Manager, e.Bind, "", e.CAOnly, e.Dir
	if len(e.CA) > 0 {
		cfg.CAFile = "ca.pem"
		if err := state.WriteFile(filepath.Join(e.Dir, cfg.CAFile), e.CA, 0o600); err != nil {
			return fmt.Errorf("agent: save certificate authority: %w", err)
		}
	}
	if err := state.Save(cfg); err != nil {
		return fmt.Errorf("agent: save config: %w", err)
	}
	if err := state.SaveCredential(e.Dir, res.Credential); err != nil {
		return fmt.Errorf("agent: save credential: %w", err)
	}
	fmt.Fprintf(out, "enrolled as sensor %s (site %s)\n", res.Sensor, res.Site)
	return nil
}

// Sink stores listener events in sp. It never blocks on the network and never
// calls back into the engine. A failed append is logged without event bytes.
func Sink(sp *spool.Spool) func(wire.Event) {
	return func(ev wire.Event) {
		if err := sp.Append(ev); err != nil {
			log.Printf("agent: could not spool event: %v", err)
		}
		Hits.Hit(ev)
		if h := observer.Load(); h != nil {
			(*h)(ev)
		}
	}
}

// observer sees each event Sink stores while Run runs: the packet capture
// slices the packets around it.
var observer atomic.Pointer[func(wire.Event)]

// loop holds the timings; tests shorten them or inject the sleeper.
type loop struct {
	interval   time.Duration // between successful cycles
	rejected   time.Duration // between syncs while the manager answers 403
	backoffMin time.Duration
	backoffMax time.Duration
	jitter     func() float64 // in [0, 1)
	sleep      func(ctx context.Context, d time.Duration) bool
	check      time.Duration // between drift checks
	executable func() (string, error)
}

func defaults() *loop {
	return &loop{
		interval:   5 * time.Second,
		rejected:   60 * time.Second,
		backoffMin: 5 * time.Second,
		backoffMax: 60 * time.Second,
		jitter:     rand.Float64,
		sleep:      sleep,
		check:      filedecoy.CheckInterval,
		executable: executable,
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// backoff is the wait after the nth consecutive failure: backoffMin doubling
// to backoffMax, less up to 20% jitter so it never exceeds backoffMax.
func (l *loop) backoff(n int) time.Duration {
	d := l.backoffMin
	for i := 1; i < n && d < l.backoffMax; i++ {
		d *= 2
	}
	d = min(d, l.backoffMax)
	return d*8/10 + time.Duration(l.jitter()*float64(d)/5)
}

// Decoys serve a plan's network decoys: a listener.Engine in this process, or
// an apart.Remote with one in a process of its own.
type Decoys interface {
	SetPersona(*listener.Persona)
	Persona() *listener.Persona
	SetDetail(on bool)
	SetCapture(version int, level string)
	SetReplay(on bool)
	SetTrail(*wire.Trail)
	SetSigns(on bool)
	SetUploads(func(event string, files []listener.Upload))
	SetReplier(listener.Replier)
	Reconcile(m *wire.Manifest, revision int) map[string]wire.State
	Reached() map[string]time.Time
	Identities() []wire.IdentityState
}

// Apart is whether the network decoys run in a process without rights, and
// why not; main sets it before Run.
var Apart wire.Apart

// Hits is the machine's own log of hits, nil without one; main sets it.
var Hits *hitlog.Log

// Connects is why the process of the decoys could open connections of its own,
// empty when it cannot; main sets it with Apart.
var Connects string

// Run serves the cached plan, then syncs every 5 s until ctx is done. It
// returns an error when the agent is not enrolled, and ErrRestart after it
// replaced its own binary or put the previous one back. The caller owns, and
// closes, engine and sp. Decoy files go in the location folders (`shared`
// in cfg.SharedDir when set), are recorded in cfg.LedgerPath() and are
// checked for drift every 30 s.
func Run(ctx context.Context, cfg state.Config, client *wire.Client, engine Decoys, sp *spool.Spool) error {
	return defaults().run(ctx, cfg, client, engine, sp)
}

func (l *loop) run(ctx context.Context, cfg state.Config, client *wire.Client, engine Decoys, sp *spool.Spool) error {
	credential, err := state.LoadCredential(cfg.Dir)
	if err != nil {
		return fmt.Errorf("agent: not enrolled: %w", err)
	}
	updates, err := newUpdater(cfg.Dir, l.executable)
	if err != nil {
		return err
	}
	listener.KeepKeys(filepath.Join(cfg.Dir, "tls"))
	defer listener.KeepKeys("")
	files := filedecoy.New(cfg.SharedDir, cfg.LedgerPath(), Sink(sp), time.Now)
	slices := newSlicer(pcap.New())
	defer slices.apply(nil, nil)
	see := slices.observe
	observer.Store(&see)
	defer observer.Store(nil)
	s := &surfaces{engine: engine, files: files, watcher: filedecoy.NewWatcher(files), dir: cfg.Dir, limits: cfg.Limits, started: time.Now(),
		capture: slices.health, updates: updates, crumbs: crumbs.New(cfg.Dir, nil, crumbs.SystemRegistry())}
	defer s.watcher.Close()
	if cfg.Reach == nil || *cfg.Reach {
		reachCtx, stopReach := context.WithCancel(ctx)
		s.reach = reach.New()
		defer func() {
			stopReach()
			s.reach.Wait()
		}()
		ctx = reachCtx
	}
	s.applyPersona(nil, credential) // until the manager sends its own
	// The drift check runs on its own clock, so a failing manager does not
	// delay it; it has stopped before run returns and the caller closes sp.
	checkCtx, stopCheck := context.WithCancel(ctx)
	var checking sync.WaitGroup
	checking.Add(1)
	go func() {
		defer checking.Done()
		for sleep(checkCtx, l.check) {
			files.Check()
		}
	}()
	defer func() {
		stopCheck()
		checking.Wait()
	}()

	var saved []byte
	var trail *wire.Trail // what is laid in the decoys now
	if d, ok, err := state.LoadDesired(cfg.Dir); err != nil {
		log.Printf("agent: ignoring unreadable cached plan: %v", err)
	} else if ok {
		saved, _ = json.Marshal(d)
		d = s.within(d)
		engine.SetDetail(d.Detail >= 1)
		engine.SetCapture(d.Detail, d.Capture)
		engine.SetReplay(d.Replay)
		engine.SetTrail(d.Trail)
		engine.SetSigns(d.Signs)
		if d.Trail != nil {
			client.HasTrail(d.Trail.ID)
		}
		trail = d.Trail
		s.applyPersona(d.Persona, credential)
		s.serve(plan(d))
		slices.apply(d.PacketCapture, d.Manifest)
	}
	sh := &shipper{client: client, credential: credential, sp: sp}
	uploads := &uploader{}
	defer engine.SetUploads(nil)
	defer engine.SetReplier(nil)
	replier := newReplier(ctx, client, credential)
	// Who stops the agent is told apart from who cuts it off. Not after an
	// update, which begins again at once.
	defer func() {
		if ctx.Err() != nil {
			bye, cancel := context.WithTimeout(context.WithoutCancel(ctx), goodbye)
			defer cancel()
			if client.Leave(bye, credential, s.report(sp)) == nil {
				log.Print("agent: told the manager that it stops")
			}
		}
	}()
	failures := 0
	for {
		wait := l.interval
		report := s.report(sp)
		d, err := client.Sync(ctx, credential, report)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, wire.ErrRejected):
			// As the sensor does: stop serving, forget the plan, keep asking.
			log.Print("agent: manager rejected the credential; stopped serving and cleared the cached plan")
			s.refused = nil
			s.serve(nil, 0)
			if err := state.ClearDesired(cfg.Dir); err != nil {
				log.Printf("agent: could not clear cached plan: %v", err)
			}
			saved = nil
			failures = 0
			wait = l.rejected
		case errors.Is(err, wire.ErrContract):
			// Not transient, but retrying is the only way to recover once the
			// manager is upgraded; back off rather than exit and crash-loop.
			log.Printf("agent: manager refused the report as outside its contract (%v); check agent and manager versions", err)
			s.reach.Sent(report.Reach) // Not again: the rest of the report matters more.
			s.plain()
			failures++
			wait = l.backoff(failures)
			if err := updates.overdue(); err != nil {
				return err
			}
		case err != nil:
			log.Printf("agent: sync failed, serving the cached plan: %v", err)
			failures++
			wait = l.backoff(failures)
			if err := updates.overdue(); err != nil {
				return err
			}
		default:
			updates.synced()
			s.reach.Sent(report.Reach)
			s.reach.Ask(ctx, d.Reach)
			d.Reach = nil // Not part of the plan that is kept.
			if d.Trail != nil && d.Trail.Same {
				d.Trail = trail
			}
			trail = d.Trail
			client.HasTrail("")
			if trail != nil {
				client.HasTrail(trail.ID)
			}
			engine.SetTrail(trail)
			engine.SetSigns(d.Signs)
			kept := d
			d = s.within(d)
			s.reportUpdate = d.Updates
			engine.SetDetail(d.Detail >= 1)
			engine.SetCapture(d.Detail, d.Capture)
			engine.SetReplay(d.Replay)
			if d.Uploads {
				engine.SetUploads(uploads.add)
			} else {
				engine.SetUploads(nil)
			}
			if d.Replies {
				engine.SetReplier(replier)
			} else {
				engine.SetReplier(nil)
			}
			sh.detail = d.Detail >= 1
			s.health = d.Health
			s.reportService = d.Service
			s.reportIdentities = d.Identities
			s.reportApart = d.Apart
			s.reportLimits = d.Limits
			s.applyPersona(d.Persona, credential)
			s.serve(plan(d))
			slices.apply(d.PacketCapture, d.Manifest)
			slices.ship(ctx, client, credential)
			if raw, err := json.Marshal(kept); err == nil && !bytes.Equal(raw, saved) {
				if err := state.SaveDesired(cfg.Dir, kept); err != nil {
					log.Printf("agent: could not cache plan: %v", err)
				} else {
					saved = raw
				}
			}
			if err := sh.ship(ctx); err != nil && ctx.Err() == nil {
				log.Printf("agent: %v", err)
				failures++
				wait = l.backoff(failures)
			} else {
				failures = 0
			}
			uploads.ship(ctx, client, credential) // After the events they belong to.
			// Shipped first, so the spool is as empty as it gets before a restart.
			if err := updates.offered(ctx, client, cfg.Manager, d.AgentUpdate); err != nil {
				return err
			}
		}
		if !l.sleep(ctx, wait) {
			return nil
		}
	}
}

// goodbye is how long an agent that is stopped waits for its manager.
const goodbye = 3 * time.Second

// plan is what to serve for d. A manifest without a revision is not served,
// so no event can ever carry revision 0, which the manager refuses.
func plan(d wire.Desired) (*wire.Manifest, int) {
	if d.Manifest == nil || d.Revision == nil {
		return nil, 0
	}
	return d.Manifest, *d.Revision
}

// surfaces serves a plan on both surfaces, network listeners and decoy files,
// and holds what the last serve reported.
type surfaces struct {
	engine  Decoys
	files   *filedecoy.Manager
	watcher filedecoy.Watcher
	reach   *reach.Checker // nil when agent.json switches it off

	states map[string]wire.State
	watch  wire.WatchState

	// dir and started feed the health block, sent once the manager takes it.
	dir     string
	started time.Time
	health  bool
	capture func() *wire.CaptureHealth

	// crumbs makes the profile edits; edits is what its last Reconcile said.
	crumbs *crumbs.Manager
	edits  map[string]wire.FileState

	// updates and reportUpdate feed the update block, sent once the manager
	// takes it.
	updates      *updater
	reportUpdate bool

	// reportService is whether the manager takes the service block.
	reportService bool
	// reportIdentities is whether it takes who the plan's identities are.
	reportIdentities bool
	// limits are the owner's; refused, what they leave out of the plan;
	// reportLimits, whether the manager takes them.
	limits       *limits.Limits
	refused      []string
	reportLimits bool
	// reportApart is whether it takes how the decoys run.
	reportApart bool

	// persona is the seed of the persona the engine has; reportPersona is
	// set once the manager sends one, which is when it takes the summary.
	persona       wire.PersonaSeed
	reportPersona bool
}

// plain makes the next reports what every manager takes, until an answer says
// again what else this one does. A manager put back to an older release does
// not take what the newer one asked for, and would refuse every report.
func (s *surfaces) plain() {
	s.health, s.reportUpdate, s.reportPersona, s.reportService, s.reportIdentities, s.reportApart, s.reportLimits = false, false, false, false, false, false, false
}

// applyPersona gives the engine the manager's persona, or one seeded from the
// credential when the manager sends none. It is drawn again only when the
// seed or the domain changes, so the last sign-in it claims stays put.
func (s *surfaces) applyPersona(sent *wire.PersonaSeed, credential string) {
	seed := wire.PersonaSeed{Seed: "credential:" + credential}
	if sent != nil && sent.Seed != "" {
		seed = *sent
	}
	s.reportPersona = sent != nil
	if seed == s.persona && s.engine.Persona() != nil {
		return
	}
	s.persona = seed
	s.engine.SetPersona(listener.NewPersona(listener.SeedFrom(seed.Seed), seed.Domain, time.Now()))
}

// serve applies m at revision; a nil m stops everything and removes the
// decoy files. The watcher is re-armed with the current paths every time and
// must treat an unchanged set as a no-op.
func (s *surfaces) serve(m *wire.Manifest, revision int) {
	var placements []wire.Placement
	var edits []crumbs.Edit
	var assets map[string]string
	if m != nil {
		fileListeners := map[string]bool{}
		for _, l := range m.Listeners {
			if l.Protocol == listener.FileProtocol {
				fileListeners[l.ID] = true
			}
		}
		for _, p := range m.Placements {
			switch {
			case fileListeners[p.Listener] && p.FileLocation == crumbs.Location:
				edits = append(edits, crumbs.Edit{ID: p.ID, Kind: p.Edit, Content: m.Assets[p.Asset], Accounts: p.Accounts})
			case fileListeners[p.Listener]:
				placements = append(placements, p)
			}
		}
		assets = m.Assets
	}
	s.files.Reconcile(placements, assets, revision)
	if s.crumbs != nil {
		s.edits = s.crumbs.Reconcile(edits)
	}
	s.watch = s.watcher.Watch(s.files.Paths())
	s.states = s.engine.Reconcile(m, revision)
	var served []wire.Listener
	if m != nil {
		served = m.Listeners
		for _, id := range s.refused {
			s.states[id] = wire.State{Reason: limits.Reason}
		}
	}
	// By the plan and not the disk: a decoy somebody deleted was not taken
	// away by the manager.
	where := s.files.Paths()
	for _, p := range placements {
		if where[p.ID] == "" {
			where[p.ID] = p.FileName
		}
	}
	for _, e := range edits {
		where[e.ID] = "a user's profile (" + e.Kind + ")"
	}
	Hits.Serve(served, where)
}

// within cuts a manager's answer, a new one or the one kept, to what the
// machine's owner allows. Nothing of it is used before.
func (s *surfaces) within(d wire.Desired) wire.Desired {
	was := s.refused
	d, s.refused = s.limits.Cut(d)
	if len(s.refused) > 0 && !slices.Equal(was, s.refused) {
		log.Printf("agent: the manager planned %d decoys that this machine's limits do not allow: %.300s", len(s.refused), strings.Join(s.refused, ", "))
	}
	return d
}

// report is the sync body. The files and watch blocks are sent only while
// decoy files are planned, so a network-only agent's report is unchanged.
func (s *surfaces) report(sp *spool.Spool) wire.Report {
	st := sp.Report()
	info := Info()
	if filedecoy.Watching(s.watch) {
		if c, ok := readCapability[runtime.GOOS]; ok {
			info.Capabilities = append(info.Capabilities, c)
		}
	}
	r := wire.Report{
		Agent:     &info,
		Contract:  1,
		Backlog:   st.Backlog,
		Stored:    st.Stored,
		Ack:       st.Ack,
		Loss:      st.Loss,
		Gaps:      st.Gaps,
		Listeners: s.states,
		Reached:   s.engine.Reached(),
	}
	if s.files.Planned() || len(s.edits) > 0 {
		watch := filedecoy.Wire(s.watch)
		r.Files, r.Watch = s.files.States(), &watch
		if r.Files == nil {
			r.Files = map[string]wire.FileState{}
		}
		for id, st := range s.edits {
			r.Files[id] = st
		}
	}
	if s.health {
		r.Health = health(s.dir, s.started, s.capture)
	}
	if s.reportService && runtime.GOOS == "linux" {
		r.Service = &wire.Service{Limited: linuxsvc.Limits(), Profiles: crumbs.CanEdit()}
	}
	if s.reportUpdate && s.updates != nil {
		r.Update = s.updates.status()
	}
	if s.reportPersona {
		r.Persona = s.engine.Persona().Summary()
	}
	if s.reach != nil {
		info.Capabilities = append(info.Capabilities, reach.Capability)
		r.Reach = s.reach.Report()
	}
	if s.reportApart {
		r.Apart = &Apart
	}
	if s.reportLimits {
		own := s.limits.Report()
		own.Connects, own.HitLog = Connects, Hits.Kind()
		r.Limits = &own
	}
	if s.reportIdentities {
		r.Identities = s.engine.Identities()
	}
	return r
}

// poisonStrikes is how many cycles in a row the manager may refuse the head
// event on its own before it is discarded as undeliverable.
const poisonStrikes = 3

// shipper sends the spool to the manager and isolates poison events. After a
// batch is refused as outside the contract (422), it sends the head event
// alone until one is accepted; a head event refused alone on poisonStrikes
// consecutive cycles is discarded and counted as loss, so one bad event cannot
// block delivery until the spool fills.
type shipper struct {
	client     *wire.Client
	credential string
	sp         *spool.Spool
	single     bool
	// detail is whether the manager takes an event's detail (its last sync
	// answer). Events are spooled with theirs; one is sent only while it does.
	detail   bool
	strikeID string
	strikes  int
}

// ship sends up to maxBatches batches. The next batch follows only when the
// previous one was full and fully acknowledged, so an error, a mismatched
// receipt, poison isolation or an empty spool ends the cycle. It returns an
// error only for failures worth backing off on.
func (s *shipper) ship(ctx context.Context) error {
	for range maxBatches {
		more, err := s.shipBatch(ctx)
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// shipBatch sends one batch and acknowledges it only when the manager's
// receipt lists exactly the submitted ids in order (the sensor's rule); any
// other receipt leaves the batch spooled for the next cycle. more reports a
// full batch acknowledged outside poison isolation.
func (s *shipper) shipBatch(ctx context.Context) (more bool, err error) {
	n := batchSize
	if s.single {
		n = 1
	}
	batch := s.sp.Batch(n)
	if len(batch) == 0 {
		return false, nil
	}
	ids := make([]string, len(batch))
	for i, ev := range batch {
		ids[i] = ev.ID
	}
	if !s.detail {
		for i := range batch {
			batch[i].Detail = nil
		}
	}
	batch = fitBatch(batch)
	trimmed := len(batch) < len(ids)
	ids = ids[:len(batch)]
	accepted, err := s.client.Send(ctx, s.credential, batch)
	if errors.Is(err, wire.ErrContract) {
		// Deterministic, so as in the sensor there is no backoff.
		if !s.single {
			log.Printf("agent: manager refused a batch of %d events as outside its contract; sending one at a time", len(ids))
			s.single = true
			return false, nil
		}
		if s.strikeID != ids[0] {
			s.strikeID, s.strikes = ids[0], 0
		}
		s.strikes++
		if s.strikes < poisonStrikes {
			return false, nil
		}
		s.strikeID, s.strikes = "", 0
		if err := s.sp.Discard(ids); err != nil {
			return false, fmt.Errorf("discard undeliverable event %s: %w", ids[0], err)
		}
		log.Printf("agent: discarded event %s after the manager refused it %d times; reported as loss", ids[0], poisonStrikes)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("send events: %w", err)
	}
	if !slices.Equal(accepted, ids) {
		log.Printf("agent: manager receipt does not match the %d submitted events; keeping them", len(ids))
		return false, nil
	}
	if err := s.sp.Ack(ids); err != nil {
		return false, fmt.Errorf("acknowledge events: %w", err)
	}
	s.single, s.strikeID, s.strikes = false, "", 0
	return len(ids) == batchSize || trimmed, nil
}

// maxBatchBytes bounds the events of one request, well inside the 512 KB the
// manager reads: a hundred events with full details are more than that, and
// a request the manager cannot read would be retried for ever.
const maxBatchBytes = 256 << 10

// fitBatch returns the head of batch that is at most maxBatchBytes as JSON,
// and always its first event.
func fitBatch(batch []wire.Event) []wire.Event {
	size := 0
	for i, ev := range batch {
		raw, err := json.Marshal(ev)
		if err != nil {
			continue // Send reports it
		}
		size += len(raw) + 1
		if size > maxBatchBytes && i > 0 {
			return batch[:i]
		}
	}
	return batch
}
