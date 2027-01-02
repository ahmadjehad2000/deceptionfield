// Package wire holds the JSON shapes exchanged with the manager. They mirror
// deceptionfield/contracts.py and deceptionfield/wire.py. The manager's models
// forbid unknown keys, so nothing here may emit a key the manager lacks.
package wire

import (
	"encoding/json"
	"strings"
	"time"
)

type Listener struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Port     *int   `json:"port"` // null for a file, decoy-host or poison-watch listener
	Banner   string `json:"banner"`
	// Addresses are a decoy-host listener's: private IPv4 addresses the agent
	// claims on its LAN. Names are a poison-watch listener's bait names.
	Addresses []string `json:"addresses,omitempty"`
	Names     []string `json:"names,omitempty"`
	// Tarpit holds a tcp or http listener's connections instead of answering
	// them (listener/tarpit.go).
	Tarpit bool `json:"tarpit,omitempty"`
	// ListenOn are the host's addresses the listener is served on; every one
	// the agent listens on when there are none.
	ListenOn []string `json:"listen_on,omitempty"`
}

// Identity is one server the agent pretends to be: a persona of its own for
// the addresses and listeners it names.
type Identity struct {
	ID          string   `json:"id"`
	Addresses   []string `json:"addresses,omitempty"`
	Listeners   []string `json:"listeners,omitempty"`
	WindowsName string   `json:"windows_name,omitempty"`
	LinuxName   string   `json:"linux_name,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	OS          string   `json:"os,omitempty"`
}

// IdentityState is who an identity, or an address, says it is.
type IdentityState struct {
	ID        string `json:"id"`
	Address   string `json:"address"`
	OS        string `json:"os"`
	Domain    string `json:"domain"`
	Host      string `json:"host"`
	LinuxHost string `json:"linux_host"`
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
	FileName     string `json:"file_name,omitempty"`
	FileLocation string `json:"file_location,omitempty"`
	// Edit is set on a profile placement (FileLocation "profile"): the edit
	// the crumbs package makes in each user's profile.
	Edit string `json:"edit,omitempty"`
	// Accounts is whose profiles an edit goes in; nil means everyone's.
	Accounts    *Accounts  `json:"accounts,omitempty"`
	ValidFrom   *time.Time `json:"valid_from,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
	TokenDigest string     `json:"token_digest,omitempty"`
}

// Accounts names the accounts a profile edit goes to, or those it skips.
type Accounts struct {
	Only []string `json:"only,omitempty"`
	Skip []string `json:"skip,omitempty"`
}

type Manifest struct {
	SchemaVersion int               `json:"schema_version"`
	Site          string            `json:"site"`
	Sensor        string            `json:"sensor"`
	Assets        map[string]string `json:"assets"`
	Listeners     []Listener        `json:"listeners"`
	Placements    []Placement       `json:"placements"`
	Exceptions    []json.RawMessage `json:"exceptions"`
	// Identities are the servers the agent pretends to be; PerAddress makes
	// every address without one a server of its own.
	Identities []Identity `json:"identities,omitempty"`
	PerAddress bool       `json:"per_address,omitempty"`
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
	// Detail is sent only to a manager whose sync answer says it takes it
	// (Desired.Detail); an older manager refuses an event that carries one.
	Detail *Detail `json:"detail,omitempty"`
}

// Detail is what a network decoy kept of a hit: one HTTP request, with the
// credential it carried if any, or one TCP connection. It mirrors
// deceptionfield/contracts.py Detail, which forbids unknown keys and enforces
// every limit again. It never carries a password.
type Detail struct {
	V          int           `json:"v"`
	HTTP       *HTTPDetail   `json:"http,omitempty"`
	Stream     *StreamDetail `json:"stream,omitempty"`
	Credential *Credential   `json:"credential,omitempty"`
	Session    *Session      `json:"session,omitempty"`
}

type HTTPDetail struct {
	Path         *string           `json:"path,omitempty"` // only of a request that matched no placement
	QueryNames   []string          `json:"query_names,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Auth         string            `json:"auth,omitempty"`
	BodyDeclared *int64            `json:"body_declared,omitempty"`
	BodyBytes    int               `json:"body_bytes,omitempty"`
	BodySHA256   string            `json:"body_sha256,omitempty"`
	BodyExcerpt  string            `json:"body_excerpt,omitempty"`
	Redacted     bool              `json:"redacted,omitempty"`
	// Local is the decoy host address the request came to (version 2).
	Local string `json:"local,omitempty"`
	// Generated says the page was written by the manager's model (version 2).
	Generated bool `json:"generated,omitempty"`
	// Pages is how many pages of the maze a visitor saw since the last hit;
	// only to a manager that takes it.
	Pages int `json:"pages,omitempty"`
	// TLS is how the client greeted; only to a manager that takes it.
	TLS *TLSSigns `json:"tls,omitempty"`
}

// TLSSigns is how a client greeted in TLS: a fingerprint of it, and whether it
// holds the made-up values (RFC 8701) that Chrome and its relatives add.
type TLSSigns struct {
	FP     string `json:"fp"`
	Grease bool   `json:"grease"`
}

type StreamDetail struct {
	BytesIn    int    `json:"bytes_in"`
	BytesOut   int    `json:"bytes_out"`
	DurationMS int    `json:"duration_ms"`
	Truncated  bool   `json:"truncated,omitempty"`
	Excerpt    string `json:"excerpt,omitempty"`
	Hex        string `json:"hex,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Redacted   bool   `json:"redacted,omitempty"`
	// Version 2: the address the decoy was reached on, what the protocol
	// said of the client, and a fingerprint of how it spoke.
	Local  string            `json:"local,omitempty"`
	Facts  map[string]string `json:"facts,omitempty"`
	ToolFP string            `json:"tool_fp,omitempty"`
}

// Session is what a client did in a decoy that kept it talking; only from an
// agent the manager told to capture for research.
type Session struct {
	Commands []string   `json:"commands,omitempty"`
	URLs     []string   `json:"urls,omitempty"`
	Files    []SeenFile `json:"files,omitempty"`
	Exploit  string     `json:"exploit,omitempty"`
	LoggedIn bool       `json:"logged_in,omitempty"`
	// Cast is the session as a terminal saw it, for replay: only to a manager
	// whose sync answer says replay.
	Cast []CastFrame `json:"cast,omitempty"`
}

// CastFrame is one write to or read from a decoy shell: milliseconds since
// the shell started, "o" for what the decoy wrote or "i" for a line the
// client typed, and the text.
type CastFrame struct {
	T int    `json:"t"`
	K string `json:"k"`
	D string `json:"d"`
}

type SeenFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// Shape is what a tried password looks like, never what it is.
type Shape struct {
	Length  int    `json:"length"`
	Classes string `json:"classes"`
	Mask    string `json:"mask"`
}

// Challenge is a challenge-response a client answered with. The manager tests
// it against the client's honey passwords and keeps only a fingerprint.
type Challenge struct {
	Scheme    string `json:"scheme"`
	Challenge string `json:"challenge"`
	Response  string `json:"response"`
}

// Ntlm is what an NTLM AUTHENTICATE message says of the client.
type Ntlm struct {
	Version string `json:"version"`
	Flags   string `json:"flags"`
	OS      string `json:"os,omitempty"`
}

// Credential is a sign-in tried on a decoy: the user name, and of the
// password only its length and 8 hex digits of its SHA-256, which the
// manager stores under a key of its own.
type Credential struct {
	Method         string  `json:"method"`
	Username       string  `json:"username,omitempty"`
	PasswordLength *int    `json:"password_length,omitempty"`
	PasswordDigest *string `json:"password_digest,omitempty"`
	// Version 2.
	Domain      string     `json:"domain,omitempty"`
	Workstation string     `json:"workstation,omitempty"`
	ClientName  string     `json:"client_name,omitempty"`
	Shape       *Shape     `json:"shape,omitempty"`
	Password    *string    `json:"password,omitempty"` // research capture, cleartext protocols only
	Challenge   *Challenge `json:"challenge,omitempty"`
	Ntlm        *Ntlm      `json:"ntlm,omitempty"`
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
	// Health is sent only to a manager whose last sync answer took it
	// (Desired.Health), so an older manager never sees a field it refuses.
	Health *Health `json:"health,omitempty"`
	// Update is how the agent's last self-update ended. Sent only to a manager
	// whose last sync answer took it (Desired.Updates).
	Update *UpdateStatus `json:"update,omitempty"`
	// Persona is who the decoys say they are (listener.Persona.Summary).
	// Sent only to a manager whose last sync answer carried a persona.
	Persona map[string]string `json:"persona,omitempty"`
	// Service is how the agent's service is confined. Sent only to a manager
	// whose last sync answer took it (Desired.Service).
	Service *Service `json:"service,omitempty"`
	// Apart is how the network decoys run. Sent only to a manager that takes it.
	Apart *Apart `json:"apart,omitempty"`
	// Limits is what this machine does not let a manager ask of it. Sent only
	// to a manager that takes it (Desired.Limits).
	Limits *Limits `json:"limits,omitempty"`
	// Identities is who the plan's identities say they are. Sent only to a
	// manager that takes it (Desired.Identities), and only while there are any.
	Identities []IdentityState `json:"identities,omitempty"`
	// Reach is what a check found; sent only when the manager asked for one.
	Reach *ReachReport `json:"reach,omitempty"`
}

// Service is whether the agent's Linux service is limited to what its decoys
// need, and whether it may edit users' profiles.
type Service struct {
	Limited  bool `json:"limited"`
	Profiles bool `json:"profiles"`
}

// Apart is whether the network decoys run in a process of their own that has
// no rights on the host; Reason says why not.
type Apart struct {
	On     bool   `json:"on"`
	Reason string `json:"reason"`
}

// Limits is what a manager may ask of this machine (internal/limits), and what
// its decoys may do.
type Limits struct {
	// Ports are the only ones a decoy may listen on; null is any.
	Ports         *[]string `json:"ports"`
	PacketCapture bool      `json:"packet_capture"`
	Passwords     bool      `json:"passwords"`
	WebContent    bool      `json:"web_content"`
	// HitLog is where the machine writes each hit as well: "system", "syslog"
	// or nowhere. Which server that is, is not the manager's to know.
	HitLog string `json:"hit_log"`
	// Connects is why the decoys' process could open connections of its own;
	// empty when it cannot.
	Connects string `json:"connects"`
}

// UpdateStatus is the outcome of the agent's last self-update
// (docs/agents.md, "Automatic updates").
type UpdateStatus struct {
	State  string    `json:"state"` // updated, rolled-back or failed
	From   string    `json:"from_version"`
	To     string    `json:"to_version"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// ReachAsk is the client's other decoys the manager wants tried
// (internal/reach). It says N of each back.
type ReachAsk struct {
	ID      int           `json:"id"`
	Targets []ReachTarget `json:"targets"`
}

type ReachTarget struct {
	N       int    `json:"n"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// ReachReport is how each of them went.
type ReachReport struct {
	ID      int          `json:"id"`
	Results []ReachFound `json:"results"`
}

type ReachFound struct {
	N       int    `json:"n"`
	Outcome string `json:"outcome"`
}

// AgentUpdate is the manager's offer of a newer agent binary for this OS and
// architecture: where to fetch it (relative to the manager) and its SHA-256.
type AgentUpdate struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	// Again changes each time an admin asks for this version whatever happened
	// before; sent only to an agent with the "update-again" capability.
	Again string `json:"again,omitempty"`
}

// Health is how the agent itself is doing: shown on its Status tab and turned
// into problems by the manager (health.py).
type Health struct {
	UptimeS       int64    `json:"uptime_s"`
	MemoryBytes   uint64   `json:"memory_bytes"`
	Goroutines    int      `json:"goroutines"`
	DiskFreeBytes *uint64  `json:"disk_free_bytes"` // Of the state directory; nil when unknown.
	Clock         string   `json:"clock"`           // The agent's UTC time when it sent the report (RFC 3339).
	Addresses     []string `json:"addresses"`       // Its own unicast addresses, at most 16.
	// Capture is the packet capture's state; nil when this build has none.
	Capture *CaptureHealth `json:"capture,omitempty"`
}

// CaptureHealth is the packet capture's backend and counters.
type CaptureHealth struct {
	Backend   string `json:"backend"` // af_packet, bpf, npcap, pktmon or none
	Available bool   `json:"available"`
	Enabled   bool   `json:"enabled"`
	State     string `json:"state"` // off, capturing, failed, unavailable
	Packets   uint64 `json:"packets"`
	Dropped   uint64 `json:"dropped"`
	RingBytes uint64 `json:"ring_bytes"`
	LastError string `json:"last_error"`
}

// MarshalJSON keeps addresses a list, never null.
func (h Health) MarshalJSON() ([]byte, error) {
	type plain Health
	if h.Addresses == nil {
		h.Addresses = []string{}
	}
	return json.Marshal(plain(h))
}

// Desired is the sync response.
type Desired struct {
	Manifest   *Manifest `json:"manifest"`
	Revision   *int      `json:"revision"`
	Generation int       `json:"generation"`
	ResetEpoch int       `json:"reset_epoch"`
	// Detail is the newest Detail version the manager takes in an event; 0
	// from a manager older than the detail contract.
	Detail int `json:"detail,omitempty"`
	// Capture is what protocol decoys keep: "research" or "standard"; empty
	// from a manager older than the protocol decoys, which is standard.
	Capture string `json:"capture,omitempty"`
	// Health is whether the manager takes the report's health block; false
	// from a manager older than agent health.
	Health bool `json:"health,omitempty"`
	// PacketCapture is set while an MSSP admin has packet capture on for
	// this agent (docs/packet-capture.md); nil means off.
	PacketCapture *PacketCapture `json:"packet_capture,omitempty"`
	// Updates is whether the manager takes the report's update block; false
	// from a manager older than automatic agent updates.
	Updates bool `json:"updates,omitempty"`
	// Service is whether the manager takes the report's service block.
	Service bool `json:"service,omitempty"`
	// Apart is whether the manager takes the report's apart block.
	Apart bool `json:"apart,omitempty"`
	// Limits is whether the manager takes the report's limits block.
	Limits bool `json:"limits,omitempty"`
	// Identities is whether the manager takes the report's identities.
	Identities bool `json:"identities,omitempty"`
	// Uploads is whether the manager takes files written to the SMB decoy
	// (POST /wire/uploads/); false from an older manager.
	Uploads bool `json:"uploads,omitempty"`
	// Replies is whether the manager writes decoy replies with its
	// self-hosted model (/wire/replies/).
	Replies bool `json:"replies,omitempty"`
	// AgentUpdate is set when the manager bundles a newer agent and updates
	// are not paused for this client; nil otherwise.
	AgentUpdate *AgentUpdate `json:"agent_update,omitempty"`
	// Reach is set while the manager wants the client's other decoys tried.
	Reach *ReachAsk `json:"reach,omitempty"`
	// Signs is whether the manager takes how an HTTPS client greeted
	// (HTTPDetail.TLS).
	Signs bool `json:"signs,omitempty"`
	// Trail is what leads from this agent's decoys to others; nil from a
	// manager without trails.
	Trail *Trail `json:"trail,omitempty"`
	// Persona seeds who this agent's decoys say they are; nil from a manager
	// older than personas, when the agent seeds one from its credential.
	Persona *PersonaSeed `json:"persona,omitempty"`
	// Replay is whether the manager takes a research session's terminal
	// frames (Session.Cast); false from an older manager.
	Replay bool `json:"replay,omitempty"`
}

// PersonaSeed is the manager's persona for one agent: a seed the manager
// derives with its secret, and the client's NetBIOS domain.
type PersonaSeed struct {
	Seed   string `json:"seed"`
	Domain string `json:"domain,omitempty"`
}

// PacketCapture is the manager's packet capture settings for one agent.
type PacketCapture struct {
	Snaplen int `json:"snaplen"`
	RingMB  int `json:"ring_mb"`
	BeforeS int `json:"before_s"`
	AfterS  int `json:"after_s"`
	DailyMB int `json:"daily_mb"`
}

// CaptureUpload is one packet slice, bound to the event it surrounds.
type CaptureUpload struct {
	Event   string `json:"event"`
	Backend string `json:"backend"`
	Packets int    `json:"packets"`
	Data    []byte `json:"data"` // gzip of a pcapng; base64 in JSON.
}

// FileUpload is one part of a file a client wrote to the SMB decoy (research
// capture), bound to the event of its connection. The manager reads 512 KB a
// request, so a file goes in parts of UploadPart bytes.
type FileUpload struct {
	Event  string `json:"event"`
	Share  string `json:"share"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"` // of the whole file
	Size   int    `json:"size"`   // of the whole file
	Index  int    `json:"index"`
	Parts  int    `json:"parts"`
	Data   []byte `json:"data"` // gzip of this part; base64 in JSON.
}

// UploadPart is the most bytes of a file in one FileUpload.
const UploadPart = 256 << 10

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

// ReplyRequest asks the manager's model for a decoy's reply.
type ReplyRequest struct {
	Surface string            `json:"surface"` // shell, http, pop3, ai-api
	Session string            `json:"session"`
	Input   string            `json:"input"`
	Persona map[string]string `json:"persona,omitempty"`
}

// ReplyAnswer is the reply; Text is "" when there is none.
type ReplyAnswer struct {
	Text string `json:"text"`
}

// Trail is what the manager lays from one decoy to the next (docs/trails.md):
// what an intruder finds in a decoy, and which passwords open one.
type Trail struct {
	// ID numbers what is laid. Same says that it is what the agent has.
	ID   string `json:"id,omitempty"`
	Same bool   `json:"same,omitempty"`
	// Leads are, by the listener they lie in, sign-ins to other decoys.
	Leads map[string][]Lead `json:"leads,omitempty"`
	// Doors are, by listener, the fingerprints of the sign-ins that open it:
	// this agent never gets a password that was planted somewhere else.
	Doors map[string][]string `json:"doors,omitempty"`
	Salt  string              `json:"salt,omitempty"`
	// Maze says that the web decoys go on without an end.
	Maze bool `json:"maze,omitempty"`
	// Shared are the listeners with something in front of them that gives
	// every visitor its own address.
	Shared []string `json:"shared,omitempty"`
}

// Lead is a sign-in to another decoy. Host is empty for one on this machine.
type Lead struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Bounds of a trail an agent takes: more than that is no manager's.
const (
	TrailLeads = 3
	TrailDoors = 2000
)

// Within is the trail cut to its bounds; nil for none.
func (t *Trail) Within() *Trail {
	if t == nil {
		return nil
	}
	out := &Trail{ID: t.ID, Maze: t.Maze, Leads: map[string][]Lead{}, Doors: map[string][]string{}, Salt: t.Salt, Shared: t.Shared[:min(len(t.Shared), 64)]}
	for id, leads := range t.Leads {
		if len(out.Leads) == 64 {
			break
		}
		for _, l := range leads[:min(len(leads), TrailLeads)] {
			if plainWord(l.Host) && plainWord(l.User) && plainWord(l.Password) && l.User != "" && l.Password != "" && l.Port > 0 && l.Port < 65536 {
				out.Leads[id] = append(out.Leads[id], l)
			}
		}
	}
	for id, doors := range t.Doors {
		if len(out.Doors) == 64 {
			break
		}
		out.Doors[id] = doors[:min(len(doors), TrailDoors)]
	}
	return out
}

// plainWord says whether s can be written into a script, a table or a line of
// a history as it is: letters, digits and a few signs that mean nothing there.
func plainWord(s string) bool {
	if len(s) > 120 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("._-:", c) {
			return false
		}
	}
	return true
}
