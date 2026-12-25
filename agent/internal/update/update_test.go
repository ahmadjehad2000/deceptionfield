package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// The test binaries are text: CheckBinary accepts them unless a test says otherwise.
// shipped are the keys this source is built with. The tests bring their own,
// so that they say the same before and after a maintainer adds one.
var shipped = releaseKeys

func TestMain(m *testing.M) {
	releaseKeys = ""
	CheckBinary = func(context.Context, string, string) error { return nil }
	os.Exit(m.Run())
}

func TestABinaryThatDoesNotRunIsRefusedBeforeTheSwap(t *testing.T) {
	old := CheckBinary
	t.Cleanup(func() { CheckBinary = old })
	CheckBinary = func(context.Context, string, string) error { return errors.New("exec format error") }
	dir, exe := setup(t)
	fresh := []byte("arm64 binary")
	srv := serve(t, map[string][]byte{"/a": fresh})
	err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4",
		Offer{Version: "0.2.5", Name: "a", URL: "/a", SHA256: digest(fresh)}, t0)
	if err == nil || errors.Is(err, ErrRestart) {
		t.Fatalf("Apply = %v", err)
	}
	if read(t, exe) != "old binary" {
		t.Fatal("swapped a binary that does not run")
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Error(".new left behind")
	}
}

// The real check runs the binary and compares what it prints.
func TestCheckBinaryRunsTheBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	script := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 0.2.5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := defaultCheck(context.Background(), script, "0.2.5"); err != nil {
		t.Fatalf("the right version: %v", err)
	}
	if err := defaultCheck(context.Background(), script, "0.2.6"); err == nil {
		t.Fatal("the wrong version passed")
	}
	if err := defaultCheck(context.Background(), filepath.Join(t.TempDir(), "missing"), "0.2.5"); err == nil {
		t.Fatal("a missing binary passed")
	}
}

func setup(t *testing.T) (dir, exe string) {
	t.Helper()
	dir = t.TempDir()
	exe = filepath.Join(dir, "deceptionfield-agent")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, exe
}

func serve(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplySwapsAndRecordsPending(t *testing.T) {
	dir, exe := setup(t)
	fresh := []byte("new binary")
	srv := serve(t, map[string][]byte{"/agent/download/deceptionfield-agent-linux-amd64": fresh})
	offer := Offer{Version: "0.2.5", Name: "deceptionfield-agent-linux-amd64",
		URL: "/agent/download/deceptionfield-agent-linux-amd64", SHA256: digest(fresh)}
	err := Apply(context.Background(), srv.Client(), srv.URL+"/", dir, exe, "0.2.4", offer, t0)
	if !errors.Is(err, ErrRestart) {
		t.Fatalf("Apply = %v; want ErrRestart", err)
	}
	if read(t, exe) != "new binary" || read(t, exe+".previous") != "old binary" {
		t.Fatal("binary not swapped with the previous kept")
	}
	s, ok, _ := Load(dir)
	if !ok || !s.Pending || s.From != "0.2.4" || s.To != "0.2.5" {
		t.Fatalf("state = %+v", s)
	}
	if Report(dir) != nil {
		t.Error("a pending update is reported before it is confirmed")
	}
	if err := Synced(dir); err != nil {
		t.Fatal(err)
	}
	if r := Report(dir); r == nil || r.State != "updated" || r.To != "0.2.5" {
		t.Fatalf("report after sync = %+v", r)
	}
}

func TestApplyRefusesAWrongHash(t *testing.T) {
	dir, exe := setup(t)
	srv := serve(t, map[string][]byte{"/a": []byte("tampered")})
	offer := Offer{Version: "0.2.5", Name: "a", URL: "/a", SHA256: digest([]byte("genuine"))}
	err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4", offer, t0)
	if err == nil || errors.Is(err, ErrRestart) {
		t.Fatalf("Apply = %v; want a hash error", err)
	}
	if read(t, exe) != "old binary" {
		t.Fatal("binary replaced despite a hash mismatch")
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Error(".new left behind")
	}
}

func TestApplyIgnoresSameVersionAndMalformedOffers(t *testing.T) {
	dir, exe := setup(t)
	if err := Apply(context.Background(), http.DefaultClient, "http://x", dir, exe, "0.2.5",
		Offer{Version: "0.2.5"}, t0); err != nil {
		t.Fatalf("same version: %v", err)
	}
	for _, o := range []Offer{
		{Version: "0.2.5", Name: "a", URL: "/a", SHA256: "zz"},
		{Version: "0.2.5", Name: "../a", URL: "/a", SHA256: digest(nil)},
		{Version: "0.2.5", Name: "a", URL: "file:///etc/passwd", SHA256: digest(nil)},
	} {
		if err := Apply(context.Background(), http.DefaultClient, "http://x", dir, exe, "0.2.4", o, t0); err == nil {
			t.Errorf("offer %+v accepted", o)
		}
	}
}

func TestSignedReleaseIsVerified(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, spare, _ := ed25519.GenerateKey(rand.Reader)
	keys(t, spare.Public().(ed25519.PublicKey), pub) // Any one of the keys will do.
	fresh := []byte("signed binary")
	sums := []byte(fmt.Sprintf("%s  deceptionfield-agent-linux-arm64\n", digest(fresh)))
	files := map[string][]byte{
		"/d/deceptionfield-agent-linux-arm64": fresh,
		"/agent/download/SHA256SUMS":          sums,
		"/agent/download/SHA256SUMS.sig":      ed25519.Sign(priv, sums),
	}
	offer := Offer{Version: "0.2.5", Name: "deceptionfield-agent-linux-arm64",
		URL: "/d/deceptionfield-agent-linux-arm64", SHA256: digest(fresh)}

	dir, exe := setup(t)
	srv := serve(t, files)
	if err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4", offer, t0); !errors.Is(err, ErrRestart) {
		t.Fatalf("signed: %v", err)
	}

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	files["/agent/download/SHA256SUMS.sig"] = ed25519.Sign(other, sums)
	dir, exe = setup(t)
	if err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4", offer, t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("signed by another key: %v", err)
	}
	delete(files, "/agent/download/SHA256SUMS.sig")
	if err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4", offer, t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("unsigned: %v", err)
	}
	if read(t, exe) != "old binary" {
		t.Fatal("swapped without a valid signature")
	}
}

// keys makes pubs the release keys of this build for one test.
func keys(t *testing.T, pubs ...ed25519.PublicKey) {
	t.Helper()
	old := releaseKeys
	t.Cleanup(func() { releaseKeys = old })
	releaseKeys = "# The keys of a test\n\n"
	for _, pub := range pubs {
		releaseKeys += base64.StdEncoding.EncodeToString(pub) + "\r\n"
	}
}

func TestTheBuiltInKeysCanBeRead(t *testing.T) {
	keys(t)
	releaseKeys = shipped
	if _, err := Keys(); err != nil {
		t.Fatal(err)
	}
	keys(t)
	releaseKeys += "bm90IGEga2V5\n"
	dir, exe := setup(t)
	err := Apply(context.Background(), http.DefaultClient, "http://x", dir, exe, "0.2.4", Offer{Version: "0.2.5"}, t0)
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("a build with a broken key takes updates: %v", err)
	}
}

// A genuine older release has holes that are known by now: signed or not, it is refused before anything is fetched.
func TestAnOlderReleaseIsRefused(t *testing.T) {
	for _, c := range []struct {
		offered, current string
		later            bool
	}{
		{"0.2.5", "0.2.5-hotfix", false}, {"0.2.5-hotfix", "0.2.5-hotfix", false}, {"0.2.5-hotfix", "0.2.5-hotfix.2", false},
		{"0.2.6-rc.1", "0.2.6", false}, {"0.1.99", "0.2.0", false}, {"dev", "0.2.5", false}, {"0.2.6", "dev", false},
		{"0.2.6 ", "0.2.5", false}, {"0.2.6-evil", "0.2.5", false}, {"", "0.2.5", false}, {"9999999.0.0", "0.2.5", false},
		{"0.2.5-hotfix", "0.2.5", true}, {"0.2.5-hotfix.2", "0.2.5-hotfix", true}, {"0.2.6-rc.1", "0.2.5-hotfix.9", true},
		{"0.2.6rc2", "0.2.6-rc.1", true}, {"0.2.10", "0.2.9", true}, {"1.0.0", "0.99.99", true},
	} {
		if got := newer(c.offered, c.current); got != c.later {
			t.Errorf("newer(%q, %q) = %v", c.offered, c.current, got)
		}
	}
	dir, exe := setup(t)
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer srv.Close()
	err := Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.5-hotfix",
		Offer{Version: "0.2.5", Name: "a", URL: "/a", SHA256: digest(nil)}, t0)
	if !errors.Is(err, ErrRefused) || asked || read(t, exe) != "old binary" {
		t.Fatalf("an older release: %v, fetched %v", err, asked)
	}
}

func pending(t *testing.T) (dir, exe string) {
	t.Helper()
	dir, exe = setup(t)
	os.WriteFile(exe, []byte("new binary"), 0o755)
	os.WriteFile(exe+".previous", []byte("old binary"), 0o755)
	if err := save(dir, State{From: "0.2.4", To: "0.2.5", At: t0, Pending: true}); err != nil {
		t.Fatal(err)
	}
	return dir, exe
}

func TestRollbackAfterTooManyStarts(t *testing.T) {
	dir, exe := pending(t)
	for i := 1; i <= MaxStarts; i++ {
		deadline, err := Started(dir, exe, t0.Add(time.Duration(i)*time.Second))
		if err != nil || !deadline.Equal(t0.Add(RollbackAfter)) {
			t.Fatalf("start %d: %v %v", i, deadline, err)
		}
	}
	if _, err := Started(dir, exe, t0.Add(time.Minute)); !errors.Is(err, ErrRestart) {
		t.Fatalf("start %d = %v; want ErrRestart", MaxStarts+1, err)
	}
	if read(t, exe) != "old binary" {
		t.Fatal("previous binary not put back")
	}
	r := Report(dir)
	if r == nil || r.State != "rolled-back" || r.To != "0.2.5" {
		t.Fatalf("report = %+v", r)
	}
	if !Refused(dir, "0.2.5") || Refused(dir, "0.2.6") {
		t.Error("a rolled-back version is not refused, or another one is")
	}
}

func TestRollbackWhenOverdue(t *testing.T) {
	dir, exe := pending(t)
	deadline, err := Started(dir, exe, t0.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := Overdue(dir, exe, deadline, t0.Add(time.Minute)); err != nil {
		t.Fatalf("before the deadline: %v", err)
	}
	if err := Overdue(dir, exe, deadline, t0.Add(RollbackAfter+time.Second)); !errors.Is(err, ErrRestart) {
		t.Fatalf("after the deadline: %v", err)
	}
	if read(t, exe) != "old binary" {
		t.Fatal("not rolled back")
	}
	// A start long after the update also rolls back.
	dir, exe = pending(t)
	if _, err := Started(dir, exe, t0.Add(RollbackAfter+time.Second)); !errors.Is(err, ErrRestart) {
		t.Fatalf("late start: %v", err)
	}
}

func TestSyncedConfirmsAndNothingPendingIsANoop(t *testing.T) {
	dir, exe := setup(t)
	if d, err := Started(dir, exe, t0); err != nil || !d.IsZero() {
		t.Fatalf("no update: %v %v", d, err)
	}
	if err := Synced(dir); err != nil {
		t.Fatal(err)
	}
	dir, exe = pending(t)
	Started(dir, exe, t0.Add(time.Second))
	if err := Synced(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Started(dir, exe, t0.Add(time.Hour)); err != nil {
		t.Fatalf("a confirmed update rolled back: %v", err)
	}
	if read(t, exe) != "new binary" {
		t.Fatal("confirmed binary replaced")
	}
}

func TestRollbackWithoutPreviousFails(t *testing.T) {
	dir, exe := setup(t)
	save(dir, State{From: "0.2.4", To: "0.2.5", At: t0, Pending: true, Starts: MaxStarts})
	_, err := Started(dir, exe, t0.Add(time.Second))
	if err == nil || errors.Is(err, ErrRestart) {
		t.Fatalf("err = %v", err)
	}
	if r := Report(dir); r == nil || r.State != "failed" {
		t.Fatalf("report = %+v", r)
	}
}

// A new binary that dies before it can count its own starts is put back by the
// one before it; one that runs is left alone.
func TestGuardPutsBackAnUpdateThatNeverRuns(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "deceptionfield-agent")
	now := time.Now()
	setup := func(pending bool) {
		os.WriteFile(exe, []byte("new"), 0o755)                  // #nosec G306
		os.WriteFile(exe+".previous", []byte("previous"), 0o755) // #nosec G306
		if err := save(dir, State{From: "0.2.4", To: "0.2.5", At: now, Pending: pending}); err != nil {
			t.Fatal(err)
		}
	}
	setup(true)
	for i := range GuardStarts {
		if back, err := Guard(dir, exe, now); back || err != nil {
			t.Fatalf("start %d: %v %v", i, back, err)
		}
	}
	back, err := Guard(dir, exe, now)
	if !back || err != nil {
		t.Fatalf("%v %v", back, err)
	}
	if raw, _ := os.ReadFile(exe); string(raw) != "previous" {
		t.Fatalf("the binary is %q", raw)
	}
	if r := Report(dir); r == nil || r.State != "rolled-back" || !Refused(dir, "0.2.5") {
		t.Fatalf("%+v", r)
	}
	setup(false)
	for range 10 {
		if back, err := Guard(dir, exe, now); back || err != nil {
			t.Fatalf("a finished update: %v %v", back, err)
		}
	}
	setup(true)
	if back, _ := Guard(dir, exe, now.Add(RollbackAfter+time.Second)); !back {
		t.Fatal("an update past its time was left")
	}
	if back, err := Guard(t.TempDir(), exe, now); back || err != nil {
		t.Fatalf("with no update: %v %v", back, err)
	}
}
