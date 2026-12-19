package filedecoy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"

	"github.com/deceptionfield/deceptionfield/agent/internal/state"
)

// record is one decoy the agent placed: where, which file (its identity) and
// what it held when written.
type record struct {
	Path string `json:"path"`
	ID   string `json:"id"`
	Size int64  `json:"size"`
	Sum  string `json:"sha256"`
}

// ledger is the set of placed decoys by path key, kept in a file in the state
// directory so a restarted agent can tell its own decoys from other files.
// An empty path keeps it in memory only.
type ledger struct {
	path    string
	records map[string]record
}

func openLedger(path string) *ledger {
	l := &ledger{path: path, records: map[string]record{}}
	if path == "" {
		return l
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return l
	}
	if err == nil {
		err = json.Unmarshal(raw, &l.records)
	}
	if err != nil {
		// Safe: with no records, no existing file is ever overwritten.
		log.Printf("filedecoy: ignoring unreadable decoy ledger: %v", err)
		l.records = map[string]record{}
	}
	return l
}

func (l *ledger) get(key string) (record, bool) {
	r, ok := l.records[key]
	return r, ok
}

// all is a copy, so callers may drop entries while ranging over it.
func (l *ledger) all() map[string]record {
	out := make(map[string]record, len(l.records))
	for k, v := range l.records {
		out[k] = v
	}
	return out
}

// set records r and saves; when the save fails nothing changes.
func (l *ledger) set(key string, r record) error {
	prev, had := l.records[key]
	l.records[key] = r
	if err := l.save(); err != nil {
		if had {
			l.records[key] = prev
		} else {
			delete(l.records, key)
		}
		return err
	}
	return nil
}

// drop forgets key. A failed save is logged: the stale record only makes a
// later placement refuse a file it cannot match, never overwrite one.
func (l *ledger) drop(key string) {
	if _, ok := l.records[key]; !ok {
		return
	}
	delete(l.records, key)
	if err := l.save(); err != nil {
		log.Printf("filedecoy: could not save the decoy ledger: %v", err)
	}
}

func (l *ledger) save() error {
	if l.path == "" {
		return nil
	}
	raw, err := json.Marshal(l.records)
	if err != nil {
		return err
	}
	return state.WriteFile(l.path, raw, 0o600)
}
