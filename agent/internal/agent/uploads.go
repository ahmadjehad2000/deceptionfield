package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"sync"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	// uploadsQueued bounds the bytes waiting to be sent; a file past it is
	// dropped (and logged): the decoy must not fill the host's memory.
	uploadsQueued = 32 << 20
	// uploadRetries is how many cycles a file waits for its event to reach the
	// manager before it is dropped.
	uploadRetries = 12
)

type uploadJob struct {
	up    wire.FileUpload
	tries int
}

// uploader holds the files written to the SMB decoy until they are sent.
type uploader struct {
	mu    sync.Mutex
	jobs  []uploadJob
	bytes int
}

// add queues the files of one connection, in parts; called by the listener
// engine.
func (u *uploader) add(event string, files []listener.Upload) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		parts := max(1, (len(f.Data)+wire.UploadPart-1)/wire.UploadPart)
		var jobs []uploadJob
		size := 0
		for i := 0; i < parts; i++ {
			var gz bytes.Buffer
			w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
			w.Write(f.Data[i*wire.UploadPart : min(len(f.Data), (i+1)*wire.UploadPart)])
			w.Close()
			size += gz.Len()
			jobs = append(jobs, uploadJob{up: wire.FileUpload{Event: event, Share: f.Share, Name: f.Name,
				SHA256: hex.EncodeToString(sum[:]), Size: len(f.Data), Index: i, Parts: parts, Data: gz.Bytes()}})
		}
		if u.bytes+size > uploadsQueued {
			log.Printf("agent: a %d-byte file written to the SMB decoy was dropped: the upload queue is full", len(f.Data))
			continue
		}
		u.bytes += size
		u.jobs = append(u.jobs, jobs...)
	}
}

func (u *uploader) take() []uploadJob {
	u.mu.Lock()
	defer u.mu.Unlock()
	jobs := u.jobs
	u.jobs = nil
	for _, j := range jobs {
		u.bytes -= len(j.up.Data)
	}
	return jobs
}

func (u *uploader) putBack(j uploadJob) {
	u.mu.Lock()
	defer u.mu.Unlock()
	j.tries++
	u.bytes += len(j.up.Data)
	u.jobs = append(u.jobs, j)
}

// ship sends the queued files. A file whose event the manager has not stored
// yet waits for the next cycle; any other refusal drops it.
func (u *uploader) ship(ctx context.Context, client *wire.Client, credential string) {
	for _, j := range u.take() {
		switch err := client.Upload(ctx, credential, j.up); {
		case err == nil:
		case ctx.Err() != nil:
			u.putBack(j)
			return
		case errors.Is(err, wire.ErrMissing) && j.tries < uploadRetries:
			u.putBack(j)
		case errors.Is(err, wire.ErrRejected), errors.Is(err, wire.ErrContract), errors.Is(err, wire.ErrMissing):
			log.Printf("agent: a file written to the SMB decoy was refused: %v", err)
		default:
			if j.tries < uploadRetries {
				u.putBack(j) // The manager is unreachable: try again.
			} else {
				log.Printf("agent: a file written to the SMB decoy was dropped: %v", err)
			}
		}
	}
}
