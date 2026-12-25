// Package crumbs places breadcrumbs that live inside things users own: a host
// entry appended to ~/.ssh/config, command lines appended to shell history,
// and PuTTY and WinSCP saved sessions in each signed-in user's registry hive.
//
// Every change is recorded in a ledger in the state directory before it is
// made (the bytes appended, whether the file or key was created), and undone
// from that record when the plan drops the breadcrumb: the appended bytes are
// cut out again, a file the agent created is deleted once it is empty, and
// only the registry keys the agent created are deleted. A file is left as the
// user had it, byte for byte. Nothing in a file says where the lines came
// from: a marker would tell an intruder the lure is a lure.
package crumbs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	// Location is the placement location of a profile edit.
	Location = "profile"
	// Capability says the agent makes profile edits; RegistryCapability that
	// it makes registry ones (Windows).
	Capability         = "profile-edit"
	RegistryCapability = "profile-registry"
	// AccountsCapability says it honours a placement's list of accounts.
	AccountsCapability = "profile-accounts"

	maxContent = 8192
)

// Kinds are the edits this package makes.
var Kinds = map[string]bool{"ssh-config": true, "history": true, "putty": true, "winscp": true}

// Profile is one user's home folder and, on Windows, registry hive.
type Profile struct {
	Name     string // the account's name
	Home     string
	UID, GID int    // -1 when ownership is not set (Windows)
	SID      string // the user's SID on Windows; "" elsewhere
}

// Registry is the part of the Windows registry the edits use, under
// HKEY_USERS\<sid>. Paths use backslashes.
type Registry interface {
	Loaded(sid string) bool
	Exists(sid, path string) (bool, error)
	Create(sid, path string) error // one key; its parent exists
	SetString(sid, path, name, value string) error
	SetDword(sid, path, name string, value uint32) error
	Delete(sid, path string) error // a key with no subkeys
}

// Change is one recorded edit.
type Change struct {
	Kind    string   `json:"kind"` // "append" or "key"
	Path    string   `json:"path"`
	SID     string   `json:"sid,omitempty"`
	Added   string   `json:"added,omitempty"`   // the bytes appended
	Created bool     `json:"created,omitempty"` // the agent created the file
	Keys    []string `json:"keys,omitempty"`    // registry keys the agent created, outermost first
}

type entry struct {
	Kind    string   `json:"kind"`
	Digest  string   `json:"digest"`
	Changes []Change `json:"changes"`
}

// Edit is one placement of the plan, with its asset.
type Edit struct {
	ID, Kind, Content string
	Accounts          *wire.Accounts // whose profiles; nil means everyone's
}

// goesTo reports whether the edit goes in p. Account names compare without
// case, as Windows' do.
func (e Edit) goesTo(p Profile) bool {
	if e.Accounts == nil {
		return true
	}
	in := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, p.Name) })
	}
	if len(e.Accounts.Only) > 0 {
		return in(e.Accounts.Only)
	}
	return !in(e.Accounts.Skip)
}

// Manager keeps the plan's profile edits in place. Safe for concurrent use.
type Manager struct {
	path     string
	profiles func() []Profile
	reg      Registry
	now      func() time.Time

	mu     sync.Mutex
	ledger map[string]*entry
	states map[string]wire.FileState
}

// New returns a manager whose ledger is crumbs.json in dir. A nil profiles
// uses the host's users; a nil reg means no registry edits.
func New(dir string, profiles func() []Profile, reg Registry) *Manager {
	if profiles == nil {
		profiles = Profiles
	}
	m := &Manager{path: filepath.Join(dir, "crumbs.json"), profiles: profiles, reg: reg, now: time.Now,
		ledger: map[string]*entry{}, states: map[string]wire.FileState{}}
	if raw, err := os.ReadFile(m.path); err == nil {
		if err := json.Unmarshal(raw, &m.ledger); err != nil {
			log.Printf("crumbs: ignoring an unreadable ledger: %v", err)
			m.ledger = map[string]*entry{}
		}
	}
	return m
}

func (m *Manager) save() error {
	raw, err := json.Marshal(m.ledger)
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// Placed is whether the ledger in dir holds an edit in some user's profile,
// made or still to be undone.
func Placed(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "crumbs.json"))
	if err != nil {
		return false
	}
	var ledger map[string]*entry
	if json.Unmarshal(raw, &ledger) != nil {
		return false
	}
	for _, e := range ledger {
		if e != nil && len(e.Changes) > 0 {
			return true
		}
	}
	return false
}

func digest(e Edit) string {
	text := e.Kind + "\x00" + e.Content
	if e.Accounts != nil { // Only then, so edits made before 0.2.4 keep their digest.
		raw, _ := json.Marshal(e.Accounts)
		text += "\x00" + string(raw)
	}
	s := sha256.Sum256([]byte(text))
	return hex.EncodeToString(s[:])
}

// Reconcile makes the edits the plan holds and undoes those it no longer
// does (or whose content changed). It returns each edit's state.
func (m *Manager) Reconcile(edits []Edit) map[string]wire.FileState {
	m.mu.Lock()
	defer m.mu.Unlock()
	wanted := map[string]Edit{}
	for _, e := range edits {
		wanted[e.ID] = e
	}
	ids := make([]string, 0, len(m.ledger))
	for id := range m.ledger {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if e, ok := wanted[id]; ok && digest(e) == m.ledger[id].Digest {
			continue
		}
		m.revert(id)
	}
	states := map[string]wire.FileState{}
	for _, e := range edits {
		if prior, ok := m.ledger[e.ID]; ok {
			states[e.ID] = m.states[e.ID]
			if states[e.ID].State == "" {
				states[e.ID] = stateOf(len(prior.Changes), nil)
			}
			continue
		}
		states[e.ID] = m.apply(e)
	}
	m.states = states
	return states
}

// Close undoes nothing: the edits stay while the agent is stopped, as decoy
// files do. Remove takes every edit off (the agent is uninstalled or retired).
func (m *Manager) Remove() {
	m.Reconcile(nil)
}

func stateOf(made int, errs []string) wire.FileState {
	switch {
	case made > 0:
		return wire.FileState{State: "present"}
	case len(errs) > 0:
		return wire.FileState{State: "failed", Reason: trim(strings.Join(errs, "; "), 80)}
	default:
		return wire.FileState{State: "absent"} // No profile uses it: no ~/.ssh, no shell history.
	}
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (m *Manager) apply(e Edit) wire.FileState {
	if !Kinds[e.Kind] {
		return wire.FileState{State: "failed", Reason: "unknown edit"}
	}
	if len(e.Content) > maxContent {
		return wire.FileState{State: "failed", Reason: "edit too large"}
	}
	ent := &entry{Kind: e.Kind, Digest: digest(e)}
	m.ledger[e.ID] = ent
	var errs []string
	record := func(c Change) error {
		ent.Changes = append(ent.Changes, c)
		if err := m.save(); err != nil { // Recorded before it is made.
			ent.Changes = ent.Changes[:len(ent.Changes)-1]
			return errors.New("ledger not saved")
		}
		return nil
	}
	for _, p := range m.profiles() {
		if !e.goesTo(p) {
			continue
		}
		var err error
		switch e.Kind {
		case "ssh-config":
			err = m.sshConfig(p, e.Content, record)
		case "history":
			err = m.history(p, e.Content, record)
		case "putty", "winscp":
			err = m.session(p, e.Kind, e.Content, record)
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := m.save(); err != nil {
		errs = append(errs, "ledger not saved")
	}
	return stateOf(len(ent.Changes), errs)
}

// errLater means a change could not be undone now but can be later: the
// user's registry hive is not loaded while they are signed out, or the agent
// may not write in home folders at the moment (a service limited since).
var errLater = errors.New("not now")

// errNotAllowed: the edit is none that a breadcrumb makes (limits.go).
var errNotAllowed = errors.New("refused by this agent: not one of the edits it makes")

// pending is the ledger prefix of edits left to undo once that is possible.
const pending = "removing:"

// revert undoes every change of the entry, then forgets it. Changes in a hive
// that is not loaded stay in the ledger under pending+id and are tried again
// at every Reconcile.
func (m *Manager) revert(id string) {
	ent := m.ledger[id]
	var later []Change
	for i := len(ent.Changes) - 1; i >= 0; i-- {
		c := ent.Changes[i]
		var err error
		switch c.Kind {
		case "append":
			err = cut(c)
		case "key":
			err = m.deleteKeys(c)
		}
		if errors.Is(err, errLater) {
			later = append([]Change{c}, later...)
		} else if err != nil {
			log.Printf("crumbs: %s: %v", c.Path, err)
		}
	}
	delete(m.ledger, id)
	delete(m.states, id)
	if len(later) > 0 {
		key := id
		if !strings.HasPrefix(key, pending) {
			key = pending + id
		}
		m.ledger[key] = &entry{Kind: ent.Kind, Changes: append(m.leftover(key), later...)}
	}
	if err := m.save(); err != nil {
		log.Printf("crumbs: ledger not saved: %v", err)
	}
}

// appendTo appends block (which ends in a newline) to path, creating the file
// when create is set and it is missing; the change is recorded first.
func appendTo(path string, block []byte, create bool, p Profile, record func(Change) error) error {
	old, err := os.ReadFile(path)
	exists := err == nil
	switch {
	case errors.Is(err, os.ErrNotExist) && !create:
		return nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s unreadable", filepath.Base(path))
	}
	if exists && bytes.Contains(old, bytes.TrimRight(block, "\r\n")) {
		return nil // Already there (placed before the ledger was lost): leave it be.
	}
	added := block
	if len(old) > 0 && old[len(old)-1] != '\n' {
		nl := []byte("\n")
		if bytes.Contains(old, []byte("\r\n")) {
			nl = []byte("\r\n")
		}
		added = append(nl, block...)
	}
	if err := record(Change{Kind: "append", Path: path, Added: string(added), Created: !exists}); err != nil {
		return err
	}
	if !exists {
		if err := os.WriteFile(path, added, 0o600); err != nil {
			return fmt.Errorf("%s not written", filepath.Base(path))
		}
		if p.UID >= 0 {
			os.Chown(path, p.UID, p.GID)
		}
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("%s not writable", filepath.Base(path))
	}
	defer f.Close()
	if _, err := f.Write(added); err != nil {
		return fmt.Errorf("%s not written", filepath.Base(path))
	}
	return nil
}

// cut removes the appended bytes again: the last copy of them in the file. A
// file the agent created and that holds nothing else is deleted.
func cut(c Change) error {
	data, err := os.ReadFile(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errLater, err)
	}
	at := bytes.LastIndex(data, []byte(c.Added))
	if at < 0 {
		return errors.New("the added lines are no longer there as written; left as is")
	}
	rest := append(append([]byte(nil), data[:at]...), data[at+len(c.Added):]...)
	if c.Created && len(rest) == 0 {
		if err := os.Remove(c.Path); err != nil {
			return fmt.Errorf("%w: %w", errLater, err)
		}
		return nil
	}
	f, err := os.OpenFile(c.Path, os.O_WRONLY|os.O_TRUNC, 0) // Keeps the file's owner and mode.
	if err != nil {
		return fmt.Errorf("%w: %w", errLater, err)
	}
	defer f.Close()
	_, err = f.Write(rest)
	return err
}

// --- ~/.ssh/config ---------------------------------------------------------------------------------

type sshContent struct {
	Block string `json:"block"`
}

func (m *Manager) sshConfig(p Profile, content string, record func(Change) error) error {
	var c sshContent
	if err := json.Unmarshal([]byte(content), &c); err != nil || c.Block == "" {
		return errors.New("malformed edit")
	}
	name, ok := sshAlias(c.Block)
	if !ok {
		return errNotAllowed
	}
	dir := filepath.Join(p.Home, ".ssh")
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil // This user does not use SSH.
	}
	if usesHost(dir, name) {
		return nil // The name is theirs, or the entry is there already.
	}
	block := c.Block
	if !strings.HasSuffix(block, "\n") {
		block += "\n"
	}
	// Separated from what is above it by a blank line, as people write it.
	return appendTo(filepath.Join(dir, "config"), []byte("\n"+block), true, p, record)
}

// --- shell history ---------------------------------------------------------------------------------

type historyContent struct {
	Unix       []string `json:"unix"`
	PowerShell []string `json:"powershell"`
}

// historyFiles are the history files of a profile that exist, with their
// kind: bash, zsh or powershell.
func historyFiles(home string) [][2]string {
	var out [][2]string
	for _, f := range [][2]string{
		{filepath.Join(home, ".bash_history"), "bash"},
		{filepath.Join(home, ".zsh_history"), "zsh"},
		{filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine",
			"ConsoleHost_history.txt"), "powershell"},
		{filepath.Join(home, ".local", "share", "powershell", "PSReadLine", "ConsoleHost_history.txt"), "powershell"},
	} {
		if st, err := os.Stat(f[0]); err == nil && st.Mode().IsRegular() {
			out = append(out, f)
		}
	}
	return out
}

// zshExtended says whether a zsh history file uses the extended format
// (": <start>:<elapsed>;<command>"), judged by its last line.
func zshExtended(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	last := lines[len(lines)-1]
	return strings.HasPrefix(last, ": ") && strings.Contains(last, ";")
}

func (m *Manager) history(p Profile, content string, record func(Change) error) error {
	var c historyContent
	if err := json.Unmarshal([]byte(content), &c); err != nil || (len(c.Unix) == 0 && len(c.PowerShell) == 0) {
		return errors.New("malformed edit")
	}
	if !allowedLines(c.Unix, unixLines) || !allowedLines(c.PowerShell, powershellLines) {
		return errNotAllowed
	}
	var errs []string
	for _, f := range historyFiles(p.Home) {
		path, kind := f[0], f[1]
		lines, nl := c.Unix, "\n"
		if kind == "powershell" {
			lines, nl = c.PowerShell, "\r\n"
			if strings.HasPrefix(path, p.Home+string(filepath.Separator)+".local") {
				nl = "\n" // pwsh on Linux and macOS
			}
		}
		if len(lines) == 0 {
			continue
		}
		if kind == "zsh" && zshExtended(path) {
			start := m.now().Add(-time.Duration(len(lines)) * 47 * time.Second).Unix()
			out := make([]string, len(lines))
			for i, l := range lines {
				out[i] = fmt.Sprintf(": %d:0;%s", start+int64(i)*47, l)
			}
			lines = out
		}
		block := strings.Join(lines, nl) + nl
		if err := appendTo(path, []byte(block), false, p, record); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// --- saved sessions (registry) ---------------------------------------------------------------------

type sessionContent struct {
	Root   string         `json:"root"` // e.g. Software\SimonTatham\PuTTY\Sessions
	Name   string         `json:"name"`
	Values []sessionValue `json:"values"`
}

type sessionValue struct {
	Name   string `json:"name"`
	String string `json:"string,omitempty"`
	Dword  *int64 `json:"dword,omitempty"`
}

func (m *Manager) session(p Profile, kind, content string, record func(Change) error) error {
	if m.reg == nil || p.SID == "" || !m.reg.Loaded(p.SID) {
		return nil // No registry here, or the user is not signed in: their hive is not loaded.
	}
	var c sessionContent
	if err := json.Unmarshal([]byte(content), &c); err != nil || c.Root == "" || c.Name == "" ||
		strings.ContainsAny(c.Name, `\/`) || len(c.Values) == 0 {
		return errors.New("malformed edit")
	}
	if !allowedSession(kind, c) {
		return errNotAllowed
	}
	key := c.Root + `\` + c.Name
	if ok, err := m.reg.Exists(p.SID, key); err != nil || ok {
		return nil // A session of that name is the user's: never touched.
	}
	// The keys to create, outermost first: those of the path that are missing.
	parts := strings.Split(key, `\`)
	var created []string
	for i := range parts {
		k := strings.Join(parts[:i+1], `\`)
		ok, err := m.reg.Exists(p.SID, k)
		if err != nil {
			return errors.New("registry unreadable")
		}
		if !ok {
			created = append(created, k)
		}
	}
	if err := record(Change{Kind: "key", Path: key, SID: p.SID, Keys: created}); err != nil {
		return err
	}
	for _, k := range created {
		if err := m.reg.Create(p.SID, k); err != nil {
			return errors.New("registry key not created")
		}
	}
	for _, v := range c.Values {
		var err error
		if v.Dword != nil {
			err = m.reg.SetDword(p.SID, key, v.Name, uint32(*v.Dword))
		} else {
			err = m.reg.SetString(p.SID, key, v.Name, v.String)
		}
		if err != nil {
			return errors.New("registry value not set")
		}
	}
	return nil
}

// leftover is what is already waiting under key, when revert is called for
// another id that maps there (never, as ids are unique; kept for safety).
func (m *Manager) leftover(key string) []Change {
	if e, ok := m.ledger[key]; ok {
		return e.Changes
	}
	return nil
}

func (m *Manager) deleteKeys(c Change) error {
	if m.reg == nil || !m.reg.Loaded(c.SID) {
		return errLater
	}
	for i := len(c.Keys) - 1; i >= 0; i-- {
		if ok, _ := m.reg.Exists(c.SID, c.Keys[i]); !ok {
			continue
		}
		if err := m.reg.Delete(c.SID, c.Keys[i]); err != nil {
			return fmt.Errorf("key %s not deleted: %v", c.Keys[i], err)
		}
	}
	return nil
}
