// Package update replaces the agent binary with the one its manager offers,
// and puts the previous one back when the new one does not come up.
//
// The manager offers an update in its sync answer when it bundles a newer
// agent than the one reporting: the binary's name, where to fetch it and its
// SHA-256. The manager is not trusted with that: whoever took it over could
// offer any program to every machine. So the agent takes a later release only
// (version.go), and only one listed in a SHA256SUMS that is signed with a key
// built into it (release.keys), whose private half no manager ever has. It
// keeps the running binary as <exe>.previous, moves the new one into place,
// writes update.json in its state directory and exits so its service manager
// (systemd, launchd or the Windows SCM) starts the new one.
//
// The new binary must sync within RollbackAfter of its first start, and may
// start at most MaxStarts times without a sync. Otherwise it puts
// <exe>.previous back and exits again, and the manager is told so in the next
// report. That version is tried again after RetryAfter, or once when the
// manager says that an admin asked for it (Offer.Again): what stopped it may
// have been a manager out of reach for five minutes.
package update

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

//go:embed release.keys
var releaseKeys string

// ErrRefused is an offer this agent will not take whatever the manager says:
// not a later release, or not signed with a key it knows.
var ErrRefused = errors.New("refused")

// Keys are the release keys of this build.
func Keys() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for line := range strings.Lines(releaseKeys) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("update: a built-in release key is malformed")
		}
		out = append(out, key)
	}
	return out, nil
}

// Signed says whether sig is a signature of sums by one of keys.
func Signed(keys []ed25519.PublicKey, sums, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize &&
		slices.ContainsFunc(keys, func(key ed25519.PublicKey) bool { return ed25519.Verify(key, sums, sig) })
}

const (
	// MaxBytes is the largest binary the agent accepts.
	MaxBytes = 64 << 20
	// MaxStarts is how many starts the new binary gets without a sync.
	MaxStarts = 3
	// GuardStarts is how many starts the previous binary allows the new one:
	// one more than MaxStarts, so a new one that runs decides for itself.
	GuardStarts = MaxStarts + 1
	// RollbackAfter is how long the new binary gets to sync once, from its
	// first start: a service manager may take minutes to start it (Windows).
	RollbackAfter = 5 * time.Minute
	// MinRun is what a later start gets when that time is over: the machine may
	// have been off meanwhile. MaxStarts still ends it.
	MinRun = time.Minute
	// RetryAfter is how long a version that was put back is left alone.
	RetryAfter = 24 * time.Hour
	stateFile  = "update.json"
	// signedList is where the manager keeps the signed list. A download mirror
	// may hold the binary alone: the signature counts, not where it came from.
	signedList = "/agent/download/SHA256SUMS"
)

// CheckBinary runs a downloaded binary before it replaces the running one: it
// must start and print the offered version. A binary that cannot run here (the
// wrong architecture, a corrupt file, a crash at start) would never reach the
// code that rolls it back, so it is refused before the swap. Replaced in tests.
var CheckBinary = defaultCheck

func defaultCheck(ctx context.Context, path, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return fmt.Errorf("update: the new binary does not run here: %w", err)
	}
	if got := strings.TrimSpace(string(out)); got != version {
		return fmt.Errorf("update: the new binary says it is %q, not %q", trim(got, 40), version)
	}
	return nil
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ErrRestart asks the caller to exit so the service manager starts the binary
// now in place: after an update, or after a rollback.
var ErrRestart = errors.New("update: restart to run the replaced binary")

// Offer is the manager's agent_update block.
type Offer struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	// Again is the manager's mark of the last time an admin asked for this
	// version whatever happened before. A new mark is worth one more try.
	Again string `json:"again,omitempty"`
}

// State is update.json: the update in flight, or how the last one ended.
type State struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	At      time.Time `json:"at"`              // when the binary was swapped
	First   time.Time `json:"first,omitzero"`  // the new binary's first start
	Ended   time.Time `json:"ended,omitzero"`  // when it was put back
	Again   string    `json:"again,omitempty"` // Offer.Again of this try
	Starts  int       `json:"starts"`
	Guarded int       `json:"guarded,omitempty"` // starts the previous binary has seen (Guard)
	Pending bool      `json:"pending"`
	Result  string    `json:"result,omitempty"` // updated, rolled-back or failed
	Reason  string    `json:"reason,omitempty"`
}

// Status is what the report carries of the last update.
type Status struct {
	State  string    `json:"state"`
	From   string    `json:"from_version"`
	To     string    `json:"to_version"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// Load reads update.json; ok is false when there is none.
func Load(dir string) (State, bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return State{}, false, err
	}
	return s, true, nil
}

func save(dir string, s State) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateFile))
}

// Report is the last update's outcome for the sync report, or nil.
func Report(dir string) *Status {
	s, ok, err := Load(dir)
	if err != nil || !ok || s.Pending || s.Result == "" {
		return nil
	}
	return &Status{State: s.Result, From: s.From, To: s.To, Reason: s.Reason, At: s.At}
}

// Started runs once at start. While an update is pending it counts the start;
// past MaxStarts it puts the previous binary back and returns ErrRestart. It
// returns the deadline by which a sync must succeed (zero when nothing is
// pending): RollbackAfter from the first start.
func Started(dir, exe string, now time.Time) (time.Time, error) {
	s, ok, err := Load(dir)
	if err != nil || !ok || !s.Pending {
		return time.Time{}, err
	}
	s.Starts++
	if s.Starts > MaxStarts {
		return time.Time{}, rollback(dir, exe, s, fmt.Sprintf("no sync after %d starts", s.Starts-1), now)
	}
	// Also when an older binary's Guard, which does not know First, wrote the
	// file in between, and when the clock was set back.
	if s.First.IsZero() || s.First.After(now) {
		s.First = now
	}
	if err := save(dir, s); err != nil {
		return time.Time{}, err
	}
	deadline := s.First.Add(RollbackAfter)
	if least := now.Add(MinRun); deadline.Before(least) {
		deadline = least
	}
	return deadline, nil
}

// Overdue puts the previous binary back when the deadline from Started has
// passed without a sync; the caller then exits.
func Overdue(dir, exe string, deadline, now time.Time) error {
	if deadline.IsZero() || now.Before(deadline) {
		return nil
	}
	s, ok, err := Load(dir)
	if err != nil || !ok || !s.Pending {
		return err
	}
	return rollback(dir, exe, s, "no sync within 5 minutes", now)
}

// Guard is run by the previous binary before each start of the new one (the
// systemd unit's ExecStartPre). Started counts starts too, but only a new
// binary that gets that far: one that dies before it would be started forever.
// Past GuardStarts the previous binary puts itself back; it reports whether it
// did. Starts count here, not time: the machine may have been off meanwhile.
func Guard(dir, exe string, now time.Time) (bool, error) {
	s, ok, err := Load(dir)
	if err != nil || !ok || !s.Pending {
		return false, err
	}
	s.Guarded++
	if s.Guarded <= GuardStarts {
		return false, save(dir, s)
	}
	err = rollback(dir, exe, s, fmt.Sprintf("the new agent did not run after %d starts", s.Guarded-1), now)
	if errors.Is(err, ErrRestart) {
		return true, nil
	}
	return false, err
}

// Synced marks a pending update done after the first successful sync.
func Synced(dir string) error {
	s, ok, err := Load(dir)
	if err != nil || !ok || !s.Pending {
		return err
	}
	s.Pending, s.Result = false, "updated"
	return save(dir, s)
}

func rollback(dir, exe string, s State, reason string, now time.Time) error {
	s.Ended = now
	previous := exe + ".previous"
	if _, err := os.Stat(previous); err != nil {
		s.Pending, s.Result, s.Reason = false, "failed", "no previous binary to put back: "+reason
		save(dir, s)
		return fmt.Errorf("update: %s", s.Reason)
	}
	failed := exe + ".failed"
	os.Remove(failed)
	if err := os.Rename(exe, failed); err != nil {
		return fmt.Errorf("update: rollback: %w", err)
	}
	if err := os.Rename(previous, exe); err != nil {
		os.Rename(failed, exe)
		return fmt.Errorf("update: rollback: %w", err)
	}
	s.Pending, s.Result, s.Reason = false, "rolled-back", reason
	if err := save(dir, s); err != nil {
		return err
	}
	return ErrRestart
}

// Refused says whether the last update to version ended badly here less than
// RetryAfter ago, so the agent does not fetch it again in a loop. again is the
// offer's mark: one that try did not have yet is worth another at once.
func Refused(dir, version, again string, now time.Time) bool {
	s, ok, err := Load(dir)
	if err != nil || !ok || s.Pending || s.To != version || s.Result == "updated" {
		return false
	}
	if again != "" && again != s.Again {
		return false
	}
	ended := s.Ended
	if ended.IsZero() { // Recorded by a version that did not know Ended.
		ended = s.At
	}
	since := now.Sub(ended)
	return since >= 0 && since < RetryAfter // Before it ended: the clock was set back.
}

// Apply fetches and checks the offered binary, swaps it in and records the
// pending update. It returns ErrRestart on success. base resolves a relative
// offer URL (the manager's address).
func Apply(ctx context.Context, hc *http.Client, base, dir, exe, current string, offer Offer, now time.Time) error {
	if offer.Version == "" || offer.Version == current || Refused(dir, offer.Version, offer.Again, now) {
		return nil
	}
	if !newer(offer.Version, current) {
		return fmt.Errorf("update: %w: %s is not a later release than %s", ErrRefused, trim(offer.Version, 40), current)
	}
	keys, err := Keys()
	if err != nil {
		return err
	}
	want, err := hex.DecodeString(strings.ToLower(offer.SHA256))
	if err != nil || len(want) != sha256.Size || offer.Name == "" || strings.ContainsAny(offer.Name, `/\`) {
		return fmt.Errorf("update: malformed offer")
	}
	target, err := resolve(base, offer.URL)
	if err != nil {
		return err
	}
	body, err := fetch(ctx, hc, target, MaxBytes)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], want) {
		return fmt.Errorf("update: %s does not match its SHA-256", offer.Name)
	}
	if len(keys) > 0 {
		if err := verifySigned(ctx, hc, keys, base, offer.Name, sum[:]); err != nil {
			return err
		}
	}
	fresh := exe + ".new"
	if err := os.WriteFile(fresh, body, 0o755); err != nil { // #nosec G306 -- the new agent binary must be executable
		return fmt.Errorf("update: write: %w", err)
	}
	if err := CheckBinary(ctx, fresh, offer.Version); err != nil {
		os.Remove(fresh)
		return err
	}
	previous := exe + ".previous"
	os.Remove(previous)
	if err := os.Rename(exe, previous); err != nil {
		os.Remove(fresh)
		return fmt.Errorf("update: keep previous: %w", err)
	}
	if err := os.Rename(fresh, exe); err != nil {
		os.Rename(previous, exe)
		return fmt.Errorf("update: swap: %w", err)
	}
	if err := save(dir, State{From: current, To: offer.Version, At: now, Again: trim(offer.Again, 40), Pending: true}); err != nil {
		os.Rename(exe, fresh)
		os.Rename(previous, exe)
		return fmt.Errorf("update: record: %w", err)
	}
	return ErrRestart
}

func resolve(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("update: manager address: %w", err)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("update: offer URL: %w", err)
	}
	out := b.ResolveReference(r)
	if out.Scheme != "https" && out.Scheme != "http" {
		return "", fmt.Errorf("update: offer URL must be http or https")
	}
	return out.String(), nil
}

func fetch(ctx context.Context, hc *http.Client, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update: fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update: fetch %s: HTTP %d", path.Base(req.URL.Path), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("update: fetch: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("update: %s is larger than %d bytes", path.Base(req.URL.Path), limit)
	}
	return body, nil
}

// verifySigned checks SHA256SUMS and SHA256SUMS.sig next to the binary: the
// signature over SHA256SUMS with ReleaseKey, and that SHA256SUMS lists name
// with sum.
func verifySigned(ctx context.Context, hc *http.Client, keys []ed25519.PublicKey, base, name string, sum []byte) error {
	list, err := resolve(base, signedList)
	if err != nil {
		return err
	}
	sums, err := fetch(ctx, hc, list, 1<<16)
	if err != nil {
		return err
	}
	sig, err := fetch(ctx, hc, list+".sig", 1<<10)
	if err != nil {
		return fmt.Errorf("%w: it has no signature: %w", ErrRefused, err)
	}
	if !Signed(keys, sums, sig) {
		return fmt.Errorf("update: %w: SHA256SUMS is not signed with a release key", ErrRefused)
	}
	lines := bufio.NewScanner(bytes.NewReader(sums))
	for lines.Scan() {
		digest, file, ok := strings.Cut(strings.TrimSpace(lines.Text()), "  ")
		if ok && strings.TrimPrefix(file, "*") == name {
			if strings.EqualFold(digest, hex.EncodeToString(sum)) {
				return nil
			}
			return fmt.Errorf("update: %w: the signed SHA256SUMS lists another hash for %s", ErrRefused, name)
		}
	}
	return fmt.Errorf("update: %w: the signed SHA256SUMS does not list %s", ErrRefused, name)
}
