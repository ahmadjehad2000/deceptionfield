// Package apart runs the decoys in a process of their own that has no rights
// on the host. A decoy talks to intruders all day; the agent beside it holds
// the credential, writes files in users' folders and replaces its own program.
// Should a decoy ever be taken over, that process has nothing to give: no
// root, no capability, no files, and a parent that takes only what a decoy
// has to say (Remote) and opens only the ports in the plan.
//
// Remote is the agent's side and stands in for a listener.Engine; Work is the
// decoys' side. They talk over a pair of local sockets, or pipes on Windows.
package apart

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
)

// frameMax bounds one message: the largest file the SMB decoy takes, as JSON,
// and any plan.
const frameMax = 48 << 20

// What the agent reads from the process of its decoys, which may be in an
// intruder's hands. Only a note may be long, for a file written to the SMB
// decoy; notes are served one at a time. servedAtOnce calls are in memory
// together, and the service has a limit to that.
const (
	noteMax = listener.UploadMax*4/3 + 64<<10
	callMax = 256 << 10
	// hitMax is what one hit can take as JSON: a detail (64 KB) and the rest.
	hitMax = 96 << 10
)

// servedAtOnce bounds the calls served at a time.
const servedAtOnce = 64

var (
	errClosed  = errors.New("apart: the other side is gone")
	errTimeout = errors.New("apart: no answer in time")
)

// frame is one message: a call (ID and Op), an answer to one (ID and Done), or
// a note nobody answers (Op alone).
type frame struct {
	ID    uint64          `json:"i,omitempty"`
	Op    string          `json:"o,omitempty"`
	Done  bool            `json:"d,omitempty"`
	Error string          `json:"e,omitempty"`
	Body  json.RawMessage `json:"b,omitempty"`
}

// handler serves what the other side asks. Notes are served one after another,
// in the order sent, before anything after them is read; calls each on their
// own.
type handler func(op string, body json.RawMessage) (any, error)

type link struct {
	rw     io.ReadWriteCloser
	handle handler

	writeMu sync.Mutex
	mu      sync.Mutex
	next    uint64
	waiting map[uint64]chan frame
	serving chan struct{} // a slot for each call being served
	most    uint32        // the longest message it reads,
	mostOf  int           // and the longest that is not a note; 0 is any
	err     error
	done    chan struct{} // closed when nothing more can be read
}

func newLink(rw io.ReadWriteCloser, handle handler) *link {
	return &link{rw: rw, handle: handle, waiting: map[uint64]chan frame{},
		serving: make(chan struct{}, servedAtOnce), done: make(chan struct{}), most: frameMax}
}

func (l *link) send(f frame, body any) error {
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		f.Body = raw
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(raw) > frameMax {
		return fmt.Errorf("apart: a message of %d bytes", len(raw))
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if _, err := l.rw.Write(binary.BigEndian.AppendUint32(nil, uint32(len(raw)))); err != nil {
		return err
	}
	_, err = l.rw.Write(raw)
	return err
}

// tell sends a note.
func (l *link) tell(op string, body any) error { return l.send(frame{Op: op}, body) }

// call asks for op and reads the answer into out. One that is not answered in
// time closes the link: the other side is stuck, and its supervisor's to end.
func (l *link) call(op string, body, out any, within time.Duration) error {
	answer := make(chan frame, 1)
	l.mu.Lock()
	if l.err != nil {
		l.mu.Unlock()
		return errClosed
	}
	l.next++
	id := l.next
	l.waiting[id] = answer
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.waiting, id)
		l.mu.Unlock()
	}()
	timer := time.NewTimer(within)
	defer timer.Stop()
	sent := make(chan error, 1)
	go func() { sent <- l.send(frame{ID: id, Op: op}, body) }()
	for {
		select {
		case err := <-sent:
			if err != nil {
				return err
			}
			sent = nil
		case f := <-answer:
			if f.Error != "" {
				return errors.New(f.Error)
			}
			if out == nil {
				return nil
			}
			return json.Unmarshal(f.Body, out)
		case <-l.done:
			return errClosed
		case <-timer.C:
			l.close()
			return errTimeout
		}
	}
}

func (l *link) close() { l.rw.Close() }

// run reads until the link ends, and returns why.
func (l *link) run() error {
	r := bufio.NewReader(l.rw)
	err := l.read(r)
	l.mu.Lock()
	l.err = err
	l.mu.Unlock()
	close(l.done)
	l.rw.Close()
	return err
}

func (l *link) read(r io.Reader) error {
	for {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(size[:])
		if n > l.most {
			return fmt.Errorf("apart: a message of %d bytes", n)
		}
		raw, err := io.ReadAll(io.LimitReader(r, int64(n))) // Grows as it arrives: n is only a claim.
		if err != nil {
			return err
		}
		var f frame
		if len(raw) != int(n) || json.Unmarshal(raw, &f) != nil {
			return errors.New("apart: a message that cannot be read")
		}
		if l.mostOf > 0 && len(raw) > l.mostOf && (f.Done || f.ID != 0) {
			return fmt.Errorf("apart: a request of %d bytes", n)
		}
		switch {
		case f.Done:
			l.mu.Lock()
			answer := l.waiting[f.ID]
			delete(l.waiting, f.ID)
			l.mu.Unlock()
			if answer != nil {
				answer <- f
			}
		case f.ID == 0:
			if _, err := l.handle(f.Op, f.Body); err != nil {
				return err
			}
		default:
			l.serving <- struct{}{} // One that floods the other waits.
			go l.answer(f)
		}
	}
}

func (l *link) answer(f frame) {
	defer func() { <-l.serving }()
	out, err := l.handle(f.Op, f.Body)
	back := frame{ID: f.ID, Done: true}
	if err != nil {
		back.Error, out = err.Error(), nil
	}
	l.send(back, out)
}
