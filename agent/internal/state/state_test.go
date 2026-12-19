package state

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func TestConfigRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "st")
	if err := Save(Config{Manager: "https://m", Bind: "0.0.0.0", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil || c.Manager != "https://m" || c.Bind != "0.0.0.0" || c.Dir != dir {
		t.Fatalf("c=%+v err=%v", c, err)
	}
}

func TestSharedDirIsOptional(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "st")
	if err := Save(Config{Manager: "https://m", Bind: "0.0.0.0", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "agent.json"))
	if strings.Contains(string(raw), "shared_dir") {
		t.Fatalf("an unset shared_dir was written: %s", raw)
	}
	c, err := Load(dir)
	if err != nil || c.SharedDir != "" || c.LedgerPath() != filepath.Join(dir, "decoys.json") {
		t.Fatalf("c=%+v err=%v", c, err)
	}
	other := filepath.Join(t.TempDir(), "share")
	if err := Save(Config{Manager: "https://m", Bind: "0.0.0.0", Dir: dir, SharedDir: other}); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(dir); err != nil || c.SharedDir != other {
		t.Fatalf("c=%+v err=%v", c, err)
	}
}

func TestLoadMissingConfigIsError(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("expected error")
	}
}

func TestCredentialFileMode0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes do not apply on Windows")
	}
	dir := t.TempDir()
	if err := SaveCredential(dir, "secret"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "credential"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", fi.Mode(), err)
	}
	if got, _ := LoadCredential(dir); got != "secret" {
		t.Fatalf("got %q", got)
	}
}

func TestCredentialRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := SaveCredential(dir, "secret"); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadCredential(dir); err != nil || got != "secret" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestDesiredCache(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := LoadDesired(dir); ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	rev := 3
	if err := SaveDesired(dir, wire.Desired{Revision: &rev, Generation: 2, ResetEpoch: 1}); err != nil {
		t.Fatal(err)
	}
	d, ok, err := LoadDesired(dir)
	if err != nil || !ok || *d.Revision != 3 || d.Generation != 2 || d.ResetEpoch != 1 {
		t.Fatalf("d=%+v ok=%v err=%v", d, ok, err)
	}
}

func TestClearDesired(t *testing.T) {
	dir := t.TempDir()
	if err := ClearDesired(dir); err != nil {
		t.Fatalf("clearing a missing cache: %v", err)
	}
	if err := SaveDesired(dir, wire.Desired{}); err != nil {
		t.Fatal(err)
	}
	if err := ClearDesired(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LoadDesired(dir); ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

// A stale credential.tmp, here a hard link to a file outside the directory,
// must not be written through: the agent removes it and creates the temp file
// afresh. (On Windows the hard link is refused outright by the entry check.)
func TestStaleTmpIsNotWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, "credential.tmp")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	err := SaveCredential(dir, "secret")
	if got, _ := os.ReadFile(outside); string(got) != "untouched" {
		t.Fatalf("the credential was written through the stale temp file: outside holds %q", got)
	}
	if runtime.GOOS == "windows" {
		if err == nil {
			t.Fatal("a hard-linked entry in the state directory was not refused")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadCredential(dir); got != "secret" {
		t.Fatalf("got %q", got)
	}
}

func TestStaleTmpIsReplaced(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "credential.tmp"), []byte("stale and longer than the secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveCredential(dir, "secret"); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadCredential(dir); got != "secret" {
		t.Fatalf("got %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "credential.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}
}
