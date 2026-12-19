package filedecoy

import (
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
)

// errNotRegular means the path is a link, junction, folder, FIFO or anything
// else that is not a plain file. It is never followed or read.
var errNotRegular = errors.New("filedecoy: not a regular file")

// nameSurrogate is the reparse-tag bit Windows sets on tags that name
// another file: symbolic links and mount points (junctions).
const nameSurrogate = 0x20000000

// isNameSurrogate reports whether a reparse tag redirects to another file.
// Cloud-file, dedup and similar tags do not: they are the file's own data.
func isNameSurrogate(tag uint32) bool { return tag&nameSurrogate != 0 }

// special is the lstat mode bits that are never a plain file. An irregular
// mode is not among them: Windows reports cloud files that way, so the
// handle decides (see openNoFollow).
const special = fs.ModeSymlink | fs.ModeDir | fs.ModeNamedPipe | fs.ModeSocket | fs.ModeDevice | fs.ModeCharDevice

// probe is a decoy opened without following links and checked on the handle
// itself, so what is identified and hashed is exactly what was checked.
type probe struct {
	fh   *os.File
	id   string
	size int64
	mode fs.FileMode
}

// openProbe opens path read-only without following a link and without
// blocking (a FIFO swapped in cannot stall the agent), and refuses anything
// but a plain file with errNotRegular.
func openProbe(path string) (*probe, error) {
	fh, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	fi, err := fh.Stat()
	var id string
	if err == nil {
		id, err = handleID(fh)
	}
	if err != nil {
		fh.Close()
		return nil, err
	}
	return &probe{fh: fh, id: id, size: fi.Size(), mode: fi.Mode()}, nil
}

// sum hashes at most limit+1 bytes from the handle, so a file grown since
// the stat still hashes differently and is never read whole.
func (p *probe) sum(limit int64) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(p.fh, limit+1)); err != nil {
		return out, err
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

func (p *probe) close() { p.fh.Close() }
