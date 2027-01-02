package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Timeout matches the Python sensor's manager client.
const Timeout = 4 * time.Second

// EnrollTimeout bounds enrolment. Redeeming a token is not idempotent: a
// timeout after the manager committed spends the token, so it gets far more
// time than a sync.
const EnrollTimeout = 30 * time.Second

var (
	// ErrRejected means the manager answered 403: bad credential or token.
	ErrRejected = errors.New("wire: rejected by manager")
	// ErrContract means the manager answered 422: the request is outside the
	// contract. It is neither transient nor a rejection.
	ErrContract = errors.New("wire: request outside manager contract")
	// ErrMissing means the manager answered 404: for a capture, its event is
	// not stored yet.
	ErrMissing = errors.New("wire: not found on manager")
	// ErrQuota means the manager answered 429: over a quota.
	ErrQuota = errors.New("wire: over the manager's quota")
)

type Client struct {
	base string
	hc   *http.Client
	run  string

	leaving bool
	// downloads is how updates are fetched, which may come from elsewhere than
	// the manager; nil is as everything else.
	downloads http.RoundTripper
	trail     string
}

// RunHeader numbers the run of the agent a request comes from. The number is
// drawn at each start and is nowhere on the disk, so a copy of the credential
// used elsewhere comes with another one, and the manager sees two agents.
const RunHeader = "DF-Run"

// LeaveHeader marks the last sync of an agent that is stopped in order.
const LeaveHeader = "DF-Leaving"

// TrailHeader says which trail the agent has, so that it is not sent again.
const TrailHeader = "DF-Trail"

// HasTrail notes the number of the trail the agent has.
func (c *Client) HasTrail(id string) { c.trail = id }

func newRun() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// within is the same client with more or less time.
func (c *Client) within(d time.Duration) *Client {
	return &Client{base: c.base, run: c.run, trail: c.trail, hc: &http.Client{Timeout: d, Transport: c.hc.Transport}}
}

// NewClient returns a client for the manager at base. A nil hc gets a 4 s timeout.
func NewClient(base string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: Timeout}
	}
	return &Client{base: strings.TrimRight(base, "/"), hc: hc, run: newRun()}
}

// NewEnrollClient returns a client for the manager at base with EnrollTimeout,
// trusting the authorities in ca (PEM) as well.
func NewEnrollClient(base string, ca []byte, only bool) *Client {
	return NewClient(base, httpClient(EnrollTimeout, ca, only))
}

// NewOnlyClient returns a client that takes the manager's certificate from the
// authorities in ca alone. Updates may come from another server, by any
// authority: what they are is proved by the signature made offline.
func NewOnlyClient(base string, ca []byte) *Client {
	c := NewClient(base, OnlyClient(Timeout, ca))
	c.downloads = HTTPClient(Timeout, ca).Transport
	return c
}

func (c *Client) Enroll(ctx context.Context, token, hostname string, info AgentInfo) (EnrollResult, error) {
	var out EnrollResult
	body := struct {
		Token    string    `json:"token"`
		Hostname string    `json:"hostname"`
		Agent    AgentInfo `json:"agent"`
	}{token, hostname, info}
	err := c.post(ctx, "enroll", "", body, &out)
	return out, err
}

func (c *Client) Sync(ctx context.Context, credential string, r Report) (Desired, error) {
	var out Desired
	err := c.post(ctx, "sync", credential, r, &out)
	return out, err
}

// Leave is the last report of an agent that somebody stops.
func (c *Client) Leave(ctx context.Context, credential string, r Report) error {
	var out Desired
	last := *c
	last.leaving = true
	return last.post(ctx, "sync", credential, r, &out)
}

// Send posts events and returns the IDs the manager accepted. The caller
// compares them with what it sent before acknowledging.
func (c *Client) Send(ctx context.Context, credential string, events []Event) ([]string, error) {
	var out struct {
		Accepted []string `json:"accepted"`
	}
	if events == nil {
		events = []Event{}
	}
	if err := c.post(ctx, "events", credential, struct {
		Events []Event `json:"events"`
	}{events}, &out); err != nil {
		return nil, err
	}
	return out.Accepted, nil
}

// post never puts the credential or token into an error string.
// Capture uploads one packet slice (POST /wire/captures/). It may take far
// longer than a sync, so it uses its own timeout.
func (c *Client) Capture(ctx context.Context, credential string, up CaptureUpload) error {
	slow := c.within(CaptureTimeout)
	var out struct {
		Stored bool `json:"stored"`
	}
	return slow.post(ctx, "captures", credential, up, &out)
}

// Upload sends one file written to the SMB decoy (POST /wire/uploads/).
func (c *Client) Upload(ctx context.Context, credential string, up FileUpload) error {
	slow := c.within(UploadTimeout)
	var out struct {
		Stored bool `json:"stored"`
	}
	return slow.post(ctx, "uploads", credential, up, &out)
}

// Reply asks for a decoy's reply. It never waits longer than ReplyTimeout.
func (c *Client) Reply(ctx context.Context, credential string, req ReplyRequest) (string, error) {
	quick := c.within(ReplyTimeout)
	var out ReplyAnswer
	err := quick.post(ctx, "replies", credential, req, &out)
	return out.Text, err
}

// ReplyTimeout bounds one reply: past it the decoy gives its scripted one.
const ReplyTimeout = 3 * time.Second

// UploadTimeout bounds sending one file (at most 10 MB before gzip).
const UploadTimeout = 2 * time.Minute

// Download returns an HTTP client for fetching an agent binary from the
// manager: the sync client's transport with DownloadTimeout.
func (c *Client) Download() *http.Client {
	if c.downloads != nil {
		return &http.Client{Timeout: DownloadTimeout, Transport: c.downloads}
	}
	return &http.Client{Timeout: DownloadTimeout, Transport: c.hc.Transport}
}

// DownloadTimeout bounds fetching one agent binary.
const DownloadTimeout = 5 * time.Minute

// CaptureTimeout bounds one capture upload (at most 360 KB of gzip).
const CaptureTimeout = 60 * time.Second

func (c *Client) post(ctx context.Context, op, credential string, in, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("wire: encode %s: %w", op, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/wire/"+op+"/", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("wire: build %s request: %w", op, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set(RunHeader, c.run)
	}
	if c.trail != "" {
		req.Header.Set(TrailHeader, c.trail)
	}
	if c.leaving {
		req.Header.Set(LeaveHeader, "1")
	}
	res, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("wire: %s: %w", op, err)
	}
	defer func() {
		io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
	}()
	switch {
	case res.StatusCode == http.StatusForbidden:
		return ErrRejected
	case res.StatusCode == http.StatusUnprocessableEntity:
		return contractError(res.Body)
	case res.StatusCode == http.StatusNotFound:
		return ErrMissing
	case res.StatusCode == http.StatusTooManyRequests:
		return ErrQuota
	case res.StatusCode < 200 || res.StatusCode > 299:
		return fmt.Errorf("wire: %s: manager answered %d", op, res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(out); err != nil {
		return fmt.Errorf("wire: %s: unreadable response: %w", op, err)
	}
	return nil
}

// contractError is ErrContract with the manager's reason when it gave one
// (which field and why, never the value), so the agent's log says what was
// refused. The reason is cut to 200 printable characters.
func contractError(body io.Reader) error {
	var answer struct {
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(body, 4<<10)).Decode(&answer) != nil || answer.Error == "" {
		return ErrContract
	}
	reason := []rune(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, answer.Error))
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return fmt.Errorf("%w: %s", ErrContract, string(reason))
}
