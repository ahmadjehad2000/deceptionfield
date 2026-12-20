package filedecoy

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"time"
)

// A decoy file written a minute ago looks planted. Each one is dated 20 to
// 400 days back, fixed per path and content so a restore gives it the same
// date, and on Unix takes its folder's owner, as a file a user saved there
// would (docs/fingerprinting.md).

// agedTime is the date a decoy file at path with content sum carries.
func agedTime(path string, sum []byte, now time.Time) time.Time {
	h := sha256.Sum256(append([]byte("deceptionfield.aged:"+path+":"), sum...))
	days := 20 + int(binary.BigEndian.Uint32(h[:4])%381)
	seconds := int(binary.BigEndian.Uint32(h[4:8]) % 86400)
	return now.AddDate(0, 0, -days).Truncate(24 * time.Hour).Add(time.Duration(seconds) * time.Second)
}

// age dates the file at name and gives it dir's owner where the OS allows;
// a failure leaves the file as it was written.
func age(name, dir, path string, sum []byte) {
	at := agedTime(path, sum, time.Now())
	os.Chtimes(name, at, at)
	ownLikeFolder(name, dir)
}
