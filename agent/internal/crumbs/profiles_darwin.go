//go:build darwin

package crumbs

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Profiles are the folders under /Users that belong to a user: not Shared,
// Guest or a hidden one; owner and group from the folder.
func Profiles() []Profile {
	entries, err := os.ReadDir("/Users")
	if err != nil {
		return nil
	}
	var out []Profile
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || name == "Shared" || name == "Guest" {
			continue
		}
		home := filepath.Join("/Users", name)
		st, err := os.Stat(home)
		if err != nil {
			continue
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid < 500 {
			continue
		}
		out = append(out, Profile{Name: name, Home: home, UID: int(sys.Uid), GID: int(sys.Gid)})
	}
	return out
}
