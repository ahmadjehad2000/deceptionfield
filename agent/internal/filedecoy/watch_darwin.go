//go:build darwin

package filedecoy

import (
	"bytes"
	"os/exec"
	"sync"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const esloggerPath = "/usr/bin/eslogger"

// NewWatcher returns the eslogger watcher for m.
func NewWatcher(m *Manager) Watcher {
	return newESWatcher(func(path string, a wire.Actor) { m.Opened(path, a) }, startEslogger)
}

// tailBuffer keeps the last bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2048 {
		t.buf = t.buf[len(t.buf)-2048:]
	}
	return len(p), nil
}

func startEslogger() (*esProcess, error) {
	cmd := exec.Command(esloggerPath, "open") // JSON lines
	stderr := &tailBuffer{}
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &esProcess{lines: out, stop: func() { cmd.Process.Kill() }, wait: func() (string, error) {
		err := cmd.Wait()
		stderr.mu.Lock()
		defer stderr.mu.Unlock()
		return string(bytes.TrimSpace(stderr.buf)), err
	}}, nil
}
