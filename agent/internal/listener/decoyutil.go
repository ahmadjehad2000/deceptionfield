package listener

import (
	"strings"
)

// urlEnds are the characters an address in a line ends at.
const urlEnds = " \t\r\n'\"`;|&<>()\\"

// urlsIn are the URLs in text (http, https, ftp, tftp), as a command or a
// request body names what it means to download.
func urlsIn(text string) []string {
	var out []string
	low := strings.ToLower(text)
	for _, scheme := range []string{"http://", "https://", "ftp://", "tftp://"} {
		for at := 0; len(out) < urlsMax; {
			i := strings.Index(low[at:], scheme)
			if i < 0 {
				break
			}
			start := at + i
			end := start + len(scheme)
			if start > 0 && low[start-1] >= 'a' && low[start-1] <= 'z' { // "ftp://" inside "tftp://"
				at = end
				continue
			}
			for end < len(text) && !strings.ContainsRune(urlEnds, rune(text[end])) {
				end++
			}
			if end > start+len(scheme) {
				out = append(out, text[start:end])
			}
			at = end
		}
	}
	return out
}

// shellish says whether text carries a shell command where a value belongs:
// what command injection looks like.
func shellish(text string) bool {
	for _, sign := range []string{"`", "$(", ";wget", "; wget", ";curl", "; curl", "|sh", "| sh", "&&", "/bin/sh",
		"busybox", "chmod +x", "chmod 777"} {
		if strings.Contains(text, sign) {
			return true
		}
	}
	return false
}
