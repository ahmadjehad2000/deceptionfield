package agent

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/update"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// ErrRestart is returned by Run after the agent replaced its own binary, or
// put the previous one back: the caller exits (Windows, where the SCM's
// failure actions start it again) or re-executes itself (Linux and macOS).
var ErrRestart = update.ErrRestart

// retryUpdate is how long a version whose update failed waits before it is
// tried again, so a bad download is not repeated on every sync.
const retryUpdate = time.Hour

// updater follows the manager's agent_update offers for one run.
type updater struct {
	dir, exe string
	deadline time.Time // a pending update must sync by then; zero when none
	tried    map[string]time.Time
	refused  *wire.UpdateStatus // the last offer refused, for the report, until it may be tried again
	now      func() time.Time
}

// newUpdater counts this start against a pending update and returns
// ErrRestart when that update has been rolled back. Without a usable
// executable path the agent runs on and never updates itself.
func newUpdater(dir string, executable func() (string, error)) (*updater, error) {
	u := &updater{dir: dir, tried: map[string]time.Time{}, now: time.Now}
	exe, err := executable()
	if err == nil && !replaceable(exe) {
		err = errors.New("it runs from a kept copy, " + filepath.Base(exe))
	}
	if err != nil {
		log.Printf("agent: automatic updates off: %v", err)
		return u, nil
	}
	u.exe = exe
	u.deadline, err = update.Started(dir, exe, u.now())
	if errors.Is(err, update.ErrRestart) {
		log.Print("agent: the updated agent did not sync; put the previous agent back")
		return nil, err
	}
	if err != nil {
		log.Printf("agent: update check: %v", err)
	}
	return u, nil
}

// synced confirms a pending update after a sync the manager answered.
func (u *updater) synced() {
	if u.deadline.IsZero() {
		return
	}
	if err := update.Synced(u.dir); err != nil {
		log.Printf("agent: could not confirm the update: %v", err)
		return
	}
	u.deadline = time.Time{}
	log.Printf("agent: update to %s confirmed", Version)
}

// overdue rolls a pending update back once it has gone RollbackAfter without
// a sync; it returns ErrRestart then.
func (u *updater) overdue() error {
	if u.exe == "" || u.deadline.IsZero() {
		return nil
	}
	err := update.Overdue(u.dir, u.exe, u.deadline, u.now())
	if errors.Is(err, update.ErrRestart) {
		log.Print("agent: the updated agent did not sync in time; put the previous agent back")
		return err
	}
	if err != nil {
		log.Printf("agent: update check: %v", err)
	}
	return nil
}

// offered applies the manager's offer. It returns ErrRestart once the new
// binary is in place; any other failure is logged and retried after an hour.
// A dev build never updates itself.
func (u *updater) offered(ctx context.Context, client *wire.Client, base string, offer *wire.AgentUpdate) error {
	if offer == nil || u.exe == "" || Version == "dev" || !u.deadline.IsZero() {
		return nil
	}
	try := offer.Version + " " + offer.Again // An admin who asks again does not wait for the hour.
	if at, ok := u.tried[try]; ok && u.now().Sub(at) < retryUpdate {
		return nil
	}
	u.tried[try] = u.now()
	u.refused = nil
	err := update.Apply(ctx, client.Download(), base, u.dir, u.exe, Version, update.Offer{
		Version: offer.Version, Name: offer.Name, URL: offer.URL, SHA256: offer.SHA256, Again: offer.Again,
	}, u.now())
	if errors.Is(err, update.ErrRestart) {
		log.Printf("agent: updated from %s to %s; restarting", Version, offer.Version)
		return err
	}
	if err != nil && ctx.Err() == nil {
		log.Printf("agent: update to %s failed, will retry in an hour: %v", offer.Version, err)
	}
	if errors.Is(err, update.ErrRefused) {
		u.refused = &wire.UpdateStatus{State: "failed", From: Version, To: short(offer.Version), Reason: short(strings.TrimPrefix(err.Error(), "update: ")), At: u.now()}
	}
	return nil
}

// startPath is the running binary's real path, taken once, before any update
// renames it: after the rename os.Executable names the renamed file.
var startPath = sync.OnceValues(func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
})

// StartPath is the path this process started from; main calls it first thing,
// so the restart after an update runs the new binary, not the renamed old one.
func StartPath() (string, error) { return startPath() }

// executable is the binary updates replace: the path this process started from.
func executable() (string, error) { return startPath() }

// replaceable says whether a binary at exe may update itself: not one running
// from a kept or half-written copy, which would only make another copy of it.
func replaceable(exe string) bool {
	for _, suffix := range []string{".previous", ".new", ".failed"} {
		if strings.HasSuffix(exe, suffix) {
			return false
		}
	}
	return true
}

// status is the update block for the report.
func (u *updater) status() *wire.UpdateStatus {
	if u.refused != nil {
		if u.now().Sub(u.refused.At) < retryUpdate {
			return u.refused
		}
		u.refused = nil // The manager offers it again, and it is tried again.
	}
	r := update.Report(u.dir)
	if r == nil {
		return nil
	}
	return &wire.UpdateStatus{State: r.State, From: r.From, To: r.To, Reason: r.Reason, At: r.At}
}

// short is s as the manager's contract takes a word: at most 120 characters.
func short(s string) string {
	if r := []rune(s); len(r) > 120 {
		return string(r[:120])
	}
	return s
}
