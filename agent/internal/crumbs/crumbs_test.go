package crumbs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jsonOf(t *testing.T, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func manager(t *testing.T, homes ...string) (*Manager, string) {
	state := t.TempDir()
	profiles := func() []Profile {
		out := []Profile{}
		for _, h := range homes {
			out = append(out, Profile{Home: h, UID: -1, GID: -1})
		}
		return out
	}
	m := New(state, profiles, nil)
	m.now = func() time.Time { return time.Unix(1_765_000_000, 0) }
	return m, state
}

var sshBlock = "Host build-5\n    HostName 10.20.0.5\n    User deploy\n"

func TestSSHConfigIsAppendedAndCutOutByteForByte(t *testing.T) {
	alice, bob, carol := t.TempDir(), t.TempDir(), t.TempDir()
	original := "Host github.com\n    User git" // No final newline: kept exactly as it was.
	write(t, filepath.Join(alice, ".ssh", "config"), original)
	os.MkdirAll(filepath.Join(bob, ".ssh"), 0o700) // Uses SSH, has no config yet.
	m, _ := manager(t, alice, bob, carol)          // carol has no ~/.ssh: left alone.
	edit := Edit{ID: "bc-1", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}
	st := m.Reconcile([]Edit{edit})
	if st["bc-1"].State != "present" {
		t.Fatalf("state %+v", st["bc-1"])
	}
	if got := read(t, filepath.Join(alice, ".ssh", "config")); got != original+"\n\n"+sshBlock {
		t.Fatalf("alice's config:\n%q", got)
	}
	if got := read(t, filepath.Join(bob, ".ssh", "config")); got != "\n"+sshBlock {
		t.Fatalf("bob's config:\n%q", got)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(bob, ".ssh", "config")); st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(carol, ".ssh")); !os.IsNotExist(err) {
		t.Fatal("created ~/.ssh for a user who has none")
	}
	// The same plan again changes nothing.
	m.Reconcile([]Edit{edit})
	if got := read(t, filepath.Join(alice, ".ssh", "config")); strings.Count(got, "build-5") != 1 {
		t.Fatal("appended twice")
	}
	m.Reconcile(nil)
	if got := read(t, filepath.Join(alice, ".ssh", "config")); got != original {
		t.Fatalf("not restored:\n%q", got)
	}
	if _, err := os.Stat(filepath.Join(bob, ".ssh", "config")); !os.IsNotExist(err) {
		t.Fatal("the config the agent created was not deleted")
	}
}

func TestLinesTheUserAddedAfterOursStay(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	write(t, path, "ls\ncd /srv\n")
	m, _ := manager(t, home)
	lines := []string{"mysql -h 10.20.0.5 -P 3306 -u app_reporting -p'Xy1!7' reporting"}
	m.Reconcile([]Edit{{ID: "bc-2", Kind: "history", Content: jsonOf(t, historyContent{Unix: lines})}})
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString("vim notes.txt\n")
	f.Close()
	m.Reconcile(nil)
	if got := read(t, path); got != "ls\ncd /srv\nvim notes.txt\n" {
		t.Fatalf("history:\n%q", got)
	}
}

func TestHistoryGoesOnlyToFilesThatExistInTheirOwnFormat(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".zsh_history"), ": 1764990000:0;git status\n")
	ps := filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
	write(t, ps, "Get-Process\r\n")
	m, _ := manager(t, home)
	c := historyContent{Unix: []string{"redis-cli -h 10.0.0.9 -p 6379 -a 'P1!7' info keyspace"}, PowerShell: []string{"redis-cli.exe -h 10.0.0.9 -p 6379 -a P1!7 info keyspace"}}
	st := m.Reconcile([]Edit{{ID: "bc-3", Kind: "history", Content: jsonOf(t, c)}})
	if st["bc-3"].State != "present" {
		t.Fatalf("%+v", st)
	}
	zsh := read(t, filepath.Join(home, ".zsh_history"))
	if !strings.HasPrefix(zsh, ": 1764990000:0;git status\n: ") || !strings.HasSuffix(zsh, ":0;redis-cli -h 10.0.0.9 -p 6379 -a 'P1!7' info keyspace\n") {
		t.Fatalf("zsh:\n%q", zsh)
	}
	if got := read(t, ps); got != "Get-Process\r\nredis-cli.exe -h 10.0.0.9 -p 6379 -a P1!7 info keyspace\r\n" {
		t.Fatalf("PSReadLine:\n%q", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".bash_history")); !os.IsNotExist(err) {
		t.Fatal("created a bash history")
	}
	m.Reconcile(nil)
	if read(t, filepath.Join(home, ".zsh_history")) != ": 1764990000:0;git status\n" || read(t, ps) != "Get-Process\r\n" {
		t.Fatal("not restored")
	}
}

func TestNoProfileUsesItIsAbsent(t *testing.T) {
	m, _ := manager(t, t.TempDir())
	st := m.Reconcile([]Edit{{ID: "bc-4", Kind: "history", Content: jsonOf(t, historyContent{Unix: []string{"ssh deploy@10.0.0.9"}})}})
	if st["bc-4"].State != "absent" || st["bc-4"].Reason != "" {
		t.Fatalf("%+v", st)
	}
	if st := m.Reconcile([]Edit{{ID: "bc-5", Kind: "nope", Content: "{}"}}); st["bc-5"].State != "failed" {
		t.Fatalf("%+v", st)
	}
}

func TestALineTheUserChangedIsLeftAlone(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	write(t, path, "ls\n")
	m, _ := manager(t, home)
	m.Reconcile([]Edit{{ID: "bc-6", Kind: "history", Content: jsonOf(t, historyContent{Unix: []string{"ssh deploy@h"}})}})
	write(t, path, "ls\nssh deploy@h # edited\n")
	m.Reconcile(nil)
	if got := read(t, path); got != "ls\nssh deploy@h # edited\n" {
		t.Fatalf("%q", got)
	}
}

func TestTheLedgerOutlivesTheAgentAndAChangedEditIsRedone(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	m, state := manager(t, home)
	m.Reconcile([]Edit{{ID: "bc-7", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}})
	again := New(state, m.profiles, nil)
	changed := strings.Replace(sshBlock, "User deploy", "User svc-ci", 1)
	again.Reconcile([]Edit{{ID: "bc-7", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: changed})}})
	if got := read(t, filepath.Join(home, ".ssh", "config")); got != "\n"+changed {
		t.Fatalf("%q", got)
	}
	New(state, m.profiles, nil).Reconcile(nil)
	if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); !os.IsNotExist(err) {
		t.Fatal("not removed after a restart")
	}
}

// fakeRegistry is HKEY_USERS in memory: key paths per SID, and values.
type fakeRegistry struct {
	loaded map[string]bool
	keys   map[string]bool
	values map[string]string
}

func newFake(sid string, keys ...string) *fakeRegistry {
	r := &fakeRegistry{loaded: map[string]bool{sid: true}, keys: map[string]bool{}, values: map[string]string{}}
	for _, k := range keys {
		r.keys[sid+`\`+k] = true
	}
	return r
}

func (r *fakeRegistry) Loaded(sid string) bool { return r.loaded[sid] }
func (r *fakeRegistry) Exists(sid, path string) (bool, error) {
	return r.keys[sid+`\`+path], nil
}
func (r *fakeRegistry) Create(sid, path string) error {
	if i := strings.LastIndex(path, `\`); i > 0 && !r.keys[sid+`\`+path[:i]] {
		return os.ErrNotExist
	}
	r.keys[sid+`\`+path] = true
	return nil
}
func (r *fakeRegistry) SetString(sid, path, name, value string) error {
	r.values[sid+`\`+path+`|`+name] = value
	return nil
}
func (r *fakeRegistry) SetDword(sid, path, name string, value uint32) error {
	r.values[sid+`\`+path+`|`+name] = "dword:" + string(rune('0'+value%10))
	return nil
}
func (r *fakeRegistry) Delete(sid, path string) error {
	for k := range r.keys {
		if strings.HasPrefix(k, sid+`\`+path+`\`) {
			return os.ErrPermission // has subkeys
		}
	}
	delete(r.keys, sid+`\`+path)
	for k := range r.values {
		if strings.HasPrefix(k, sid+`\`+path+`|`) {
			delete(r.values, k)
		}
	}
	return nil
}

const sid = "S-1-5-21-1-2-3-1001"

func session(t *testing.T, root, name string) string {
	port := int64(22)
	return jsonOf(t, sessionContent{Root: root, Name: name, Values: []sessionValue{
		{Name: "HostName", String: "10.20.0.5"}, {Name: "PortNumber", Dword: &port}, {Name: "UserName", String: "deploy"}}})
}

func TestASavedSessionCreatesOnlyMissingKeysAndRemovesOnlyThose(t *testing.T) {
	reg := newFake(sid, "Software")
	m := New(t.TempDir(), func() []Profile { return []Profile{{Home: t.TempDir(), UID: -1, GID: -1, SID: sid}} }, reg)
	content := session(t, `Software\SimonTatham\PuTTY\Sessions`, "build-01")
	st := m.Reconcile([]Edit{{ID: "bc-8", Kind: "putty", Content: content}})
	if st["bc-8"].State != "present" || !reg.keys[sid+`\Software\SimonTatham\PuTTY\Sessions\build-01`] ||
		reg.values[sid+`\Software\SimonTatham\PuTTY\Sessions\build-01|HostName`] != "10.20.0.5" {
		t.Fatalf("%+v %v", st, reg.keys)
	}
	m.Reconcile(nil)
	if len(reg.keys) != 1 || !reg.keys[sid+`\Software`] || len(reg.values) != 0 {
		t.Fatalf("left behind: %v %v", reg.keys, reg.values)
	}
}

func TestAUsersOwnSessionIsNeverTouched(t *testing.T) {
	reg := newFake(sid, "Software", `Software\SimonTatham`, `Software\SimonTatham\PuTTY`,
		`Software\SimonTatham\PuTTY\Sessions`, `Software\SimonTatham\PuTTY\Sessions\build-01`)
	m := New(t.TempDir(), func() []Profile { return []Profile{{Home: t.TempDir(), UID: -1, GID: -1, SID: sid}} }, reg)
	m.Reconcile([]Edit{{ID: "bc-9", Kind: "putty", Content: session(t, `Software\SimonTatham\PuTTY\Sessions`, "build-01")}})
	if len(reg.values) != 0 {
		t.Fatal("wrote into the user's own session")
	}
	m.Reconcile(nil)
	if len(reg.keys) != 5 {
		t.Fatalf("deleted a user's key: %v", reg.keys)
	}
}

func TestASignedOutUsersSessionIsRemovedWhenTheyReturn(t *testing.T) {
	reg := newFake(sid, "Software", `Software\SimonTatham`, `Software\SimonTatham\PuTTY`)
	m := New(t.TempDir(), func() []Profile { return []Profile{{Home: t.TempDir(), UID: -1, GID: -1, SID: sid}} }, reg)
	m.Reconcile([]Edit{{ID: "bc-10", Kind: "putty", Content: session(t, `Software\SimonTatham\PuTTY\Sessions`, "build-01")}})
	reg.loaded[sid] = false
	m.Reconcile(nil)
	if !reg.keys[sid+`\Software\SimonTatham\PuTTY\Sessions\build-01`] {
		t.Fatal("a key in an unloaded hive cannot have been removed")
	}
	reg.loaded[sid] = true
	m.Reconcile(nil)
	if len(reg.keys) != 3 {
		t.Fatalf("not removed once loaded: %v", reg.keys)
	}
	if len(m.ledger) != 0 {
		t.Fatalf("ledger still holds %v", m.ledger)
	}
}

// A service limited after bait was placed cannot write in home folders: what
// it cannot take off stays on record, and goes once it can.
func TestBaitThatCannotBeRemovedStaysOnRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("folder modes")
	}
	home, dir := t.TempDir(), t.TempDir()
	history := filepath.Join(home, ".bash_history")
	os.WriteFile(history, []byte("ls\n"), 0o600)
	profiles := func() []Profile { return []Profile{{Name: "a", Home: home, UID: -1, GID: -1}} }
	m := New(dir, profiles, nil)
	m.Reconcile([]Edit{{ID: "h", Kind: "history", Content: `{"unix":["ssh deploy@10.0.0.9"],"powershell":[]}`}})
	if !Placed(dir) {
		t.Fatal("nothing on record")
	}
	// A folder in the file's place refuses even root, as a read-only one does.
	held := history + ".held"
	os.Rename(history, held)
	os.Mkdir(history, 0o700)
	m.Reconcile(nil)
	if !Placed(dir) {
		t.Fatal("the record of bait that is still there was dropped")
	}
	os.Remove(history)
	os.Rename(held, history)
	New(dir, profiles, nil).Reconcile(nil) // After a restart, even.
	if raw, _ := os.ReadFile(history); string(raw) != "ls\n" || Placed(dir) {
		t.Fatalf("%q, still on record: %v", raw, Placed(dir))
	}
	if Placed(t.TempDir()) {
		t.Fatal("a host without a ledger")
	}
}

// Bait goes to the accounts named, or to all but those named, and when that
// changes every file returns to what its owner had, byte for byte.
func TestEditsGoToTheAccountsNamed(t *testing.T) {
	names := []string{"alice", "bob", "svc-ci"}
	homes := map[string]string{}
	var profiles []Profile
	before := map[string]string{}
	for _, n := range names {
		homes[n] = t.TempDir()
		before[n] = "ls -la\n" + n
		os.WriteFile(filepath.Join(homes[n], ".bash_history"), []byte(before[n]), 0o600)
		profiles = append(profiles, Profile{Name: n, Home: homes[n], UID: -1, GID: -1})
	}
	m := New(t.TempDir(), func() []Profile { return profiles }, nil)
	content := `{"unix":["ssh deploy@10.0.0.9"],"powershell":[]}`
	has := func() string {
		out := ""
		for _, n := range names {
			raw, _ := os.ReadFile(filepath.Join(homes[n], ".bash_history"))
			if strings.Contains(string(raw), "10.0.0.9") {
				out += n + " "
			} else if string(raw) != before[n] {
				t.Fatalf("%s's file was changed: %q", n, raw)
			}
		}
		return out
	}
	for _, step := range []struct {
		accounts *wire.Accounts
		want     string
	}{
		{&wire.Accounts{Only: []string{"Bob"}}, "bob "},
		{&wire.Accounts{Skip: []string{"bob"}}, "alice svc-ci "},
		{nil, "alice bob svc-ci "},
		{&wire.Accounts{Only: []string{"nobody-here"}}, ""},
		{&wire.Accounts{Skip: []string{"svc-ci", "alice"}}, "bob "},
	} {
		m.Reconcile([]Edit{{ID: "h", Kind: "history", Content: content, Accounts: step.accounts}})
		if got := has(); got != step.want {
			t.Fatalf("%+v went to %q, want %q", step.accounts, got, step.want)
		}
	}
	m.Remove()
	if got := has(); got != "" {
		t.Fatalf("left in %q", got)
	}
	// An edit that names nobody keeps the digest it had before accounts
	// existed, so an update does not write everyone's files again.
	if got := digest(Edit{Kind: "history", Content: "x"}); got != "6fa5fafc723bfa74d8447b615b8a511bd2b6357a8fdb47f0d1a78b3d9330293f" {
		t.Fatalf("digest %s", got)
	}
}
