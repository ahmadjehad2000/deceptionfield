package listener

import (
	"bytes"
	"fmt"
	"strconv"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The Git decoy (git daemon protocol, port 9418): it reads the service and
// the repository asked for, and denies access as git-daemon does for a
// repository it does not export.

func serveGit(cv *conv, h hit) *wire.Detail {
	cv.round()
	head, err := cv.read(4)
	if err != nil {
		return cv.detail(nil, "")
	}
	n, err := strconv.ParseUint(string(head), 16, 16)
	if err != nil || n < 4 {
		return cv.detail(nil, "")
	}
	body, err := cv.read(int(n) - 4)
	if err != nil {
		return cv.detail(nil, "")
	}
	parts := bytes.Split(body, []byte{0})
	request := string(parts[0])
	service, repo, _ := bytes.Cut([]byte(request), []byte(" "))
	host := ""
	for _, p := range parts[1:] {
		if bytes.HasPrefix(p, []byte("host=")) {
			host = string(p[5:])
		}
	}
	msg := fmt.Sprintf("ERR access denied or repository not exported: %s", printable(repo, 200))
	cv.write([]byte(fmt.Sprintf("%04x%s", len(msg)+4, msg)))
	return cv.detail(facts("service", string(service), "repository", string(repo), "host", host),
		fingerprint("git", string(service), fmt.Sprint(host != ""), fmt.Sprint(len(parts))))
}
