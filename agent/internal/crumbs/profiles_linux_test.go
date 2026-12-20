//go:build linux

package crumbs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPasswdKeepsUsersWhoCanSignIn(t *testing.T) {
	dir := t.TempDir()
	alice, root := filepath.Join(dir, "alice"), filepath.Join(dir, "root")
	os.Mkdir(alice, 0o700)
	os.Mkdir(root, 0o700)
	file := filepath.Join(dir, "passwd")
	os.WriteFile(file, []byte("root:x:0:0:root:"+root+":/bin/bash\n"+
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
		"alice:x:1000:1000:Alice:"+alice+":/bin/zsh\n"+
		"svc:x:1001:1001::"+alice+"x:/bin/bash\n"+ // No home folder.
		"locked:x:1002:1002::"+alice+":/bin/false\n"+
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"), 0o600)
	got := passwd(file)
	if len(got) != 2 || got[0].Home != root || got[1].Home != alice || got[1].UID != 1000 {
		t.Fatalf("%+v", got)
	}
}
