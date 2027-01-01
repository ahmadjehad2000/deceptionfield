// Package state persists the agent's configuration, credential and cached
// desired manifest under one directory.
//
// The credential lives in its own file, written mode 0600 inside a directory
// created 0700. Windows ignores those mode bits; there the directory gets a
// protected DACL instead and a directory created by another user is refused
// (see acl_windows.go).
package state

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/limits"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Config is agent.json. Dir is where it was loaded from and is not serialised.
type Config struct {
	Manager string `json:"manager"`
	Bind    string `json:"bind"`
	// SharedDir is the folder for `shared` decoy files, typically a real
	// share. When it is empty, `shared` files go in the documents location:
	// a folder inside this restricted state directory would hide them from
	// everyone else.
	SharedDir string `json:"shared_dir,omitempty"`
	// CAFile is a PEM file of certificate authorities trusted for the
	// manager besides the system's: a private authority's. A name without a
	// folder is in Dir, where enrolment keeps its copy.
	CAFile string `json:"ca_file,omitempty"`
	// CAOnly is true when the manager's certificate must come from CAFile and
	// no authority of the system's.
	CAOnly bool `json:"ca_only,omitempty"`
	// Reach is false when this machine must never try the client's other
	// decoys (internal/reach); absent, it does when the manager asks.
	Reach *bool `json:"reach,omitempty"`
	// Apart is false when the network decoys must run inside the agent, as
	// before 0.2.5-hotfix; absent, in a process without rights (internal/apart).
	Apart *bool `json:"apart,omitempty"`
	// LogHits is where each hit is written as well, for whoever runs this
	// machine: "system", or a syslog server (internal/hitlog).
	LogHits string `json:"log_hits,omitempty"`
	// Limits is what the manager may not ask of this machine.
	Limits *limits.Limits `json:"limits,omitempty"`
	Dir    string         `json:"-"`
}

// LedgerPath is where the agent records the files it placed. An agent
// enrolled before 0.2.4 keeps the name it had, which said what they are.
func (c Config) LedgerPath() string {
	old := filepath.Join(c.Dir, "decoys.json")
	if _, err := os.Stat(old); err == nil {
		return old
	}
	return filepath.Join(c.Dir, "files.json")
}

// WriteFile writes data to path atomically, through a fresh O_EXCL temp file
// renamed over it. The folder must exist.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	return writeFile(path, data, mode)
}

func ensureDir(dir string) error {
	return protectDir(dir, true)
}

// Prepare creates dir if needed and restricts it to the agent. Enrolment calls
// it before using the directory, so a directory planted by another user is
// refused before the token is spent.
func Prepare(dir string) error {
	return ensureDir(dir)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	// A stale temp file is never reused: it could be a hard link, or on
	// Windows carry another user's ACEs, so it is removed and created afresh.
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	return os.Rename(tmp, path)
}

// Load reads agent.json from dir. A missing file is an error, and so on
// Windows is a directory another user could have created.
func Load(dir string) (Config, error) {
	if err := protectDir(dir, false); err != nil {
		return Config{}, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return Config{}, err
	}
	// As in its limits, a key spelled wrong is a choice that is not kept.
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(raw, &keys)
	for key := range keys {
		if !known[key] {
			log.Printf("agent: %.60q in agent.json means nothing to this version", key)
		}
	}
	c.Dir = dir
	return c, nil
}

// known are the keys of agent.json.
var known = func() map[string]bool {
	out := map[string]bool{}
	for f := range reflect.TypeFor[Config]().Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out[name] = true
	}
	return out
}()

// Save writes agent.json into c.Dir, creating it if needed.
func Save(c Config) error {
	if c.Dir == "" {
		return errors.New("state: config has no directory")
	}
	if err := ensureDir(c.Dir); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(c.Dir, "agent.json"), raw, 0o600)
}

// SaveCredential writes the manager credential to its own 0600 file.
func SaveCredential(dir, credential string) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "credential"), []byte(credential), 0o600)
}

// LoadCredential returns the stored credential; a missing file is an error.
func LoadCredential(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "credential"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// SaveDesired caches the last desired state received from the manager.
func SaveDesired(dir string, d wire.Desired) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "desired.json"), raw, 0o600)
}

// LoadDesired returns the cached desired state; ok is false when none is cached.
func LoadDesired(dir string) (d wire.Desired, ok bool, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, "desired.json"))
	if os.IsNotExist(err) {
		return d, false, nil
	}
	if err != nil {
		return d, false, err
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, false, err
	}
	return d, true, nil
}

// ClearDesired deletes the cached desired state; a missing cache is not an error.
func ClearDesired(dir string) error {
	err := os.Remove(filepath.Join(dir, "desired.json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
