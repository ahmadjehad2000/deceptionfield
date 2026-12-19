// Package wire holds the JSON shapes exchanged with the manager. They mirror
// deceptionfield/contracts.py and deceptionfield/wire.py. The manager's models
// forbid unknown keys, so nothing here may emit a key the manager lacks.
package wire

import (
	"encoding/json"
	"time"
)

type Listener struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Port     *int   `json:"port"` // null for a file listener
	Banner   string `json:"banner"`
}

type Placement struct {
	ID       string `json:"id"`
	Listener string `json:"listener"`
	Asset    string `json:"asset"`
	Title    string `json:"title"`
	Audience string `json:"audience"`
	Owner    string `json:"owner"`
	Path     string `json:"path,omitempty"` // absent for a file placement
	// FileName and FileLocation are set on a file listener's placements.
	FileName     string     `json:"file_name,omitempty"`
	FileLocation string     `json:"file_location,omitempty"`
	ValidFrom    *time.Time `json:"valid_from,omitempty"`
	Expires      *time.Time `json:"expires,omitempty"`
	TokenDigest  string     `json:"token_digest,omitempty"`
}

type Manifest struct {
	SchemaVersion int               `json:"schema_version"`
	Site          string            `json:"site"`
	Sensor        string            `json:"sensor"`
	Assets        map[string]string `json:"assets"`
	Listeners     []Listener        `json:"listeners"`
	Placements    []Placement       `json:"placements"`
	Exceptions    []json.RawMessage `json:"exceptions"`
}

// Event is one observation. Placement marshals as null when absent.
type Event struct {
	Version   int       `json:"version"`
	ID        string    `json:"id"`
	Revision  int       `json:"revision"`
	Observed  time.Time `json:"observed"`
	Listener  string    `json:"listener"`
	Peer      string    `json:"peer"`
	Placement *string   `json:"placement"`
	Action    string    `json:"action"`
	Outcome   string    `json:"outcome"`
	Actor     *Actor    `json:"actor,omitempty"`
}

// Actor is who touched a decoy file, as far as the OS reports it. It never
// carries file contents.
type Actor struct {
	User    string `json:"user,omitempty"`
	Process string `json:"process,omitempty"`
	Pid     int    `json:"pid,omitempty"`
}

// FileState is one decoy file's state in a Report: absent, present, drifted,
// restoring or failed (with a reason).
type FileState struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// WatchState is the open watcher's state in a Report: off, starting,
// watching or unavailable (with a reason).
type WatchState struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// State is the per-listener status in a Report.
type State struct {
	Ready  bool   `json:"ready"`
	Actual *int   `json:"actual"`
	Port   *int   `json:"port"`
	Reason string `json:"reason"`
}

// Loss is a span of lost events.
type Loss struct {
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

type AgentInfo struct {
	Version      string   `json:"version"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Mode         string   `json:"mode"`
	Capabilities []string `json:"capabilities"`
}

// Report is the sync request body. Contract is always 1 and runtime is never sent.
type Report struct {
	Agent     *AgentInfo           `json:"agent,omitempty"`
	Contract  int                  `json:"contract"`
	Backlog   int                  `json:"backlog"`
	Stored    *time.Time           `json:"stored"`
	Ack       *time.Time           `json:"ack"`
	Loss      *Loss                `json:"loss"`
	Gaps      []Loss               `json:"gaps"`
	Listeners map[string]State     `json:"listeners"`
	Reached   map[string]time.Time `json:"reached"`
	Files     map[string]FileState `json:"files,omitempty"`
	Watch     *WatchState          `json:"watch,omitempty"`
}

// Desired is the sync response.
type Desired struct {
	Manifest   *Manifest `json:"manifest"`
	Revision   *int      `json:"revision"`
	Generation int       `json:"generation"`
	ResetEpoch int       `json:"reset_epoch"`
}

type EnrollResult struct {
	Credential string `json:"credential"`
	Sensor     string `json:"sensor"`
	Site       string `json:"site"`
}

// The manager rejects null for its list and dict fields, so a zero value must
// still marshal them as empty.

func (a AgentInfo) MarshalJSON() ([]byte, error) {
	type plain AgentInfo
	if a.Capabilities == nil {
		a.Capabilities = []string{}
	}
	return json.Marshal(plain(a))
}

func (r Report) MarshalJSON() ([]byte, error) {
	type plain Report
	if r.Gaps == nil {
		r.Gaps = []Loss{}
	}
	if r.Listeners == nil {
		r.Listeners = map[string]State{}
	}
	if r.Reached == nil {
		r.Reached = map[string]time.Time{}
	}
	return json.Marshal(plain(r))
}
