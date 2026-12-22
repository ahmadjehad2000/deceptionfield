package linuxsvc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const units = "/etc/systemd/system"

// ErrUnsupported is for a host without systemd.
var ErrUnsupported = errors.New("this host has no systemd")

func systemctl(args ...string) error {
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return ErrUnsupported
	}
	out, err := exec.Command(path, args...).CombinedOutput() // #nosec G204 -- systemctl with this package's own arguments
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func unitPath(name string) string { return filepath.Join(units, name+".service") }

// Install writes the unit, enables it and (re)starts it. A binary in a folder
// it shares with other programs is first moved to one of its own, with a link
// left where it was: automatic updates write there, and a limited agent must
// not be able to write beside other programs.
func Install(o Options, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root")
	}
	if !ValidName.MatchString(o.Name) {
		return fmt.Errorf("a name is 3 to 32 lower-case letters, digits and hyphens, not %q", o.Name)
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return ErrUnsupported
	}
	old, err := os.ReadFile(unitPath(o.Name))
	if err == nil {
		if _, ours := DirOf(string(old)); !ours {
			return fmt.Errorf("%s is another service's: choose another name", unitPath(o.Name))
		}
	} else if exec.Command("systemctl", "cat", o.Name+".service").Run() == nil { // #nosec G204 -- a validated name
		return fmt.Errorf("this host has a service called %s: choose another name", o.Name)
	}
	if o.Exe, err = ownFolder(o.Exe, o.Name); err != nil {
		return err
	}
	if err := rootOnly(o.Exe); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath(o.Name), []byte(Unit(o)), 0o644); err != nil { // #nosec G306 -- a unit file is public
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", o.Name + ".service"}, {"restart", o.Name + ".service"}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	kind := "limited to what its decoys need"
	if !o.Limited {
		kind = "running as root without limits"
	}
	fmt.Fprintf(out, "service %s: installed and started, %s\n", o.Name, kind)
	return nil
}

// ownFolder makes sure exe is alone in its folder, moving it to
// /usr/local/lib/NAME when it is not, and returns where it is.
func ownFolder(exe, name string) (string, error) {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	if alone(real) {
		return real, nil
	}
	dir := filepath.Join("/usr/local/lib", name)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- a program's folder is readable
		return "", err
	}
	to := filepath.Join(dir, name)
	body, err := os.ReadFile(real)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(to+".new", body, 0o755); err != nil { // #nosec G306 G703 -- the agent's own binary
		return "", err
	}
	if err := os.Rename(to+".new", to); err != nil {
		return "", err
	}
	os.Rename(real+".previous", to+".previous") // What an update kept goes along; without one there is nothing to move.
	os.Remove(real + ".failed")
	link := real + ".link"
	os.Remove(link)
	if err := os.Symlink(to, link); err != nil {
		return "", err
	}
	return to, os.Rename(link, real)
}

// rootOnly takes everyone else's right to write the binary and its folder,
// whatever umask they were made under, and refuses one that is not root's:
// whoever can replace the program has root at its next start.
func rootOnly(exe string) error {
	for _, path := range []string{filepath.Dir(exe), exe} {
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
			return fmt.Errorf("%s belongs to user %d, who could replace the program root runs: chown it to root", path, sys.Uid)
		}
		if st.Mode().Perm()&0o022 != 0 {
			if err := os.Chmod(path, st.Mode().Perm()&^0o022); err != nil {
				return err
			}
		}
	}
	return nil
}

// Existing is the state directory of the service called name, when it is this
// agent's.
func Existing(name string) (dir string, ours bool) {
	raw, err := os.ReadFile(unitPath(name))
	if err != nil {
		return "", false
	}
	return DirOf(string(raw))
}

// Uninstall stops the service and removes its unit. The enrolment and the
// binary stay.
func Uninstall(name string) error {
	if _, ours := Existing(name); !ours {
		return fmt.Errorf("no service %s of this agent", name)
	}
	if err := systemctl("disable", "--now", name+".service"); err != nil {
		return err
	}
	if err := os.Remove(unitPath(name)); err != nil {
		return err
	}
	return systemctl("daemon-reload")
}

// Start and Stop pass on to systemd.
func Start(name string) error { return systemctl("start", name+".service") }

// Stop stops the service until the next boot or start.
func Stop(name string) error { return systemctl("stop", name+".service") }

// Limits is whether this process runs under a unit's limits: it can gain no
// new privileges and most capabilities are gone.
func Limits() (limited bool) {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return limitsIn(string(raw))
}
