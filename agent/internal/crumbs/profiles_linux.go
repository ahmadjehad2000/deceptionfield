//go:build linux

package crumbs

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Profiles are the users who can sign in: root, and accounts with a UID from
// 1000 (below 65534) whose shell is not nologin or false and whose home exists.
func Profiles() []Profile { return passwd("/etc/passwd") }

func passwd(path string) []Profile {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Profile
	seen := map[string]bool{}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Split(lines.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		home, shell := fields[5], fields[6]
		if err1 != nil || err2 != nil || !(uid == 0 || (uid >= 1000 && uid < 65534)) ||
			strings.HasSuffix(shell, "nologin") || strings.HasSuffix(shell, "false") || home == "" || home == "/" ||
			seen[home] {
			continue
		}
		if st, err := os.Stat(home); err != nil || !st.IsDir() {
			continue
		}
		seen[home] = true
		out = append(out, Profile{Name: fields[0], Home: home, UID: uid, GID: gid})
	}
	return out
}
