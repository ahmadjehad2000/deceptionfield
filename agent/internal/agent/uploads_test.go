package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func TestUploadsWaitForTheirEventAndArriveGzipped(t *testing.T) {
	var mu sync.Mutex
	var got []wire.FileUpload
	missing := 2 // The event reaches the manager on the third try.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/wire/uploads/" || r.Header.Get("Authorization") != "Bearer cred" {
			w.WriteHeader(400)
			return
		}
		if missing > 0 {
			missing--
			w.WriteHeader(404)
			return
		}
		var up wire.FileUpload
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &up)
		got = append(got, up)
		w.WriteHeader(201)
		w.Write([]byte(`{"stored":true}`))
	}))
	defer srv.Close()
	client := wire.NewClient(srv.URL, nil)
	u := &uploader{}
	u.add("ev-1", []listener.Upload{{Share: "backups", Name: "a.exe", Data: []byte("MZ payload")}})
	for i := 0; i < 3; i++ {
		u.ship(context.Background(), client, "cred")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Event != "ev-1" || got[0].Name != "a.exe" || got[0].Share != "backups" ||
		got[0].Parts != 1 || got[0].Size != 10 || len(got[0].SHA256) != 64 {
		t.Fatalf("got %+v", got)
	}
	r, err := gzip.NewReader(bytes.NewReader(got[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := io.ReadAll(r); string(data) != "MZ payload" {
		t.Fatalf("data %q", data)
	}
	if u.bytes != 0 || len(u.jobs) != 0 {
		t.Fatalf("queue %d bytes, %d jobs", u.bytes, len(u.jobs))
	}
}

func TestTheUploadQueueIsBounded(t *testing.T) {
	u := &uploader{}
	big := make([]byte, 12<<20)
	rand.Read(big) // Does not compress.
	u.add("ev", []listener.Upload{{Name: "1", Data: big}, {Name: "2", Data: big}, {Name: "3", Data: big}})
	if u.bytes > uploadsQueued || len(u.jobs) == 3 {
		t.Fatalf("%d bytes in %d jobs", u.bytes, len(u.jobs))
	}
}

func TestABigFileGoesInParts(t *testing.T) {
	u := &uploader{}
	data := make([]byte, 2*wire.UploadPart+5)
	rand.Read(data)
	u.add("ev", []listener.Upload{{Name: "x", Data: data}})
	if len(u.jobs) != 3 || u.jobs[2].up.Index != 2 || u.jobs[0].up.Parts != 3 || u.jobs[1].up.Size != len(data) {
		t.Fatalf("%d jobs", len(u.jobs))
	}
	var whole []byte
	for _, j := range u.jobs {
		r, _ := gzip.NewReader(bytes.NewReader(j.up.Data))
		part, _ := io.ReadAll(r)
		whole = append(whole, part...)
	}
	if !bytes.Equal(whole, data) {
		t.Fatal("parts do not make the file")
	}
}
