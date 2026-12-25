package apart

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// checkRights reads what the kernel says of the process, on each of its threads.
func checkRights(t *testing.T, pid int) {
	t.Helper()
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil || len(tasks) == 0 {
		t.Fatal(err)
	}
	for _, task := range tasks {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/status", pid, task.Name()))
		if err != nil {
			continue // A thread that has just ended.
		}
		for l := range strings.Lines(string(raw)) {
			key, value, _ := strings.Cut(l, ":")
			f := strings.Fields(value)
			switch key {
			case "Uid", "Gid":
				for _, id := range f {
					if id < "60701" || id > "60799" || len(id) != 5 {
						t.Errorf("%s %v", key, f)
					}
				}
			case "CapEff", "CapPrm", "CapInh", "CapAmb":
				if strings.Trim(f[0], "0") != "" {
					t.Errorf("%s %s", key, f[0])
				}
			case "Groups":
				if len(f) > 1 || len(f) == 1 && f[0] < "60701" {
					t.Errorf("groups %v", f)
				}
			}
		}
	}
	root, err := os.ReadDir(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil && !errors.Is(err, fs.ErrNotExist) || len(root) != 0 { // It is a removed folder.
		t.Errorf("it sees %v of the disk (%v)", root, err)
	}
	if env, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); strings.Contains(string(env), "HOME=") {
		t.Errorf("it has the agent's environment: %q", env)
	}
}
