package crumbs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// The agent is root (LocalSystem on Windows) and a home folder belongs to
// somebody else, who can put a link, a pipe or another file in the place of
// their SSH settings at any moment. So nothing here opens a profile file by
// its path: every file is reached through an os.Root on the home folder, which
// the system keeps inside that folder whatever is swapped meanwhile, and is
// checked, read and written through one open handle.
//
// A link that stays inside the home folder is followed, because people keep
// their dotfiles in a folder of their own and link to it. One that leads out
// of it is refused.

const (
	maxFile  = 64 << 20 // a larger profile file is left alone rather than read into memory
	maxLinks = 16
)

var (
	errOut      = errors.New("leads out of the home folder")
	errNotPlain = errors.New("is not a plain file")
	errNotTheir = errors.New("does not belong to this user")
	errTooLarge = errors.New("is too large")
)

// refused reports whether err means the agent will not touch the file.
func refused(err error) bool {
	return errors.Is(err, errOut) || errors.Is(err, errNotPlain) || errors.Is(err, errNotTheir) || errors.Is(err, errTooLarge)
}

// folder is one user's home folder, held open.
type folder struct {
	root *os.Root
	path string
	uid  int // -1 where ownership is not checked (Windows)
	gid  int
}

func openHome(p Profile) (*folder, error) {
	root, err := os.OpenRoot(p.Home)
	if err != nil {
		return nil, err
	}
	return &folder{root: root, path: p.Home, uid: p.UID, gid: p.GID}, nil
}

func (h *folder) Close() { h.root.Close() }

// inside is where an absolute link target lies in the home folder.
func (h *folder) inside(target string) (string, bool) {
	homes := []string{h.path}
	if real, err := filepath.EvalSymlinks(h.path); err == nil {
		homes = append(homes, real)
	}
	for _, home := range homes {
		if rel, err := filepath.Rel(home, target); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel), true
		}
	}
	return "", false
}

// resolve follows the links in rel and returns the place they lead to, with
// no link left in it. A place that is missing is os.ErrNotExist; so is a link
// to the null device, which is how people switch their shell history off.
func (h *folder) resolve(rel string) (string, error) {
	rest := strings.Split(filepath.ToSlash(rel), "/")
	at, links := ".", 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return "", errOut
			}
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, part)
		st, err := h.root.Lstat(filepath.FromSlash(next))
		if err != nil {
			return "", err
		}
		if st.Mode()&os.ModeIrregular != 0 {
			return "", errOut // A junction, which on Windows anybody can make.
		}
		if st.Mode()&os.ModeSymlink == 0 {
			if len(rest) > 0 && !st.IsDir() {
				return "", os.ErrNotExist
			}
			at = next
			continue
		}
		if links++; links > maxLinks {
			return "", errOut
		}
		target, err := h.root.Readlink(filepath.FromSlash(next))
		if err != nil {
			return "", err
		}
		if target == os.DevNull {
			return "", os.ErrNotExist
		}
		if filepath.IsAbs(target) {
			in, ok := h.inside(target)
			if !ok {
				return "", errOut
			}
			target, at = in, "."
		} else if filepath.VolumeName(target) != "" || os.IsPathSeparator(target[0]) {
			return "", errOut
		}
		rest = append(strings.Split(filepath.ToSlash(target), "/"), rest...)
	}
	return at, nil
}

// file is an open profile file, and the folder it is in. The folder's handle
// stays on that one folder, wherever its name leads later.
type file struct {
	*os.File
	in   *os.Root
	name string
	was  os.FileInfo
}

func (f *file) Close() {
	f.File.Close()
	f.in.Close()
}

// openIn opens name in the folder in, which it closes when it fails. Only a
// plain file is opened, and never a link: a device or a pipe is not touched,
// for opening one can already do something or wait for ever.
func openIn(in *os.Root, name string, flags int) (*file, error) {
	st, err := in.Lstat(name)
	if err == nil && !st.Mode().IsRegular() {
		err = errNotPlain
	}
	if err != nil {
		in.Close()
		return nil, err
	}
	f, err := in.OpenFile(name, flags|noWait, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	was, err := f.Stat()
	if err == nil && (!was.Mode().IsRegular() || !os.SameFile(st, was)) {
		err = errNotPlain // Swapped between the two.
	}
	if err != nil {
		f.Close()
		in.Close()
		return nil, err
	}
	return &file{File: f, in: in, name: name, was: was}, nil
}

// open opens the file rel leads to, if that is in the home folder.
func (h *folder) open(rel string, flags int) (*file, error) {
	at, err := h.resolve(rel)
	if err != nil {
		return nil, err
	}
	in, err := h.root.OpenRoot(filepath.FromSlash(path.Dir(at)))
	if err != nil {
		return nil, err
	}
	return openIn(in, path.Base(at), flags)
}

// openTheirs is open for a file that belongs to the user.
func (h *folder) openTheirs(rel string, flags int) (*file, error) {
	f, err := h.open(rel, flags)
	if err != nil {
		return nil, err
	}
	if !theirs(f.File, f.was, h.uid) {
		f.Close()
		return nil, errNotTheir
	}
	return f, nil
}

// create makes the file rel, which must not exist, in a folder that belongs
// to the user, and gives it to them through its handle.
func (h *folder) create(rel string) (*os.File, error) {
	at, err := h.resolve(path.Dir(filepath.ToSlash(rel)))
	if err != nil {
		return nil, err
	}
	in, err := h.root.OpenRoot(filepath.FromSlash(at))
	if err != nil {
		return nil, err
	}
	defer in.Close()
	st, err := in.Stat(".")
	if err != nil {
		return nil, err
	}
	if !ownedBy(st, h.uid) {
		return nil, errNotTheir
	}
	name := path.Base(filepath.ToSlash(rel))
	f, err := in.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if h.uid >= 0 {
		if err := f.Chown(h.uid, h.gid); err != nil {
			f.Close()
			in.Remove(name)
			return nil, err
		}
	}
	return f, nil
}

// isLink reports whether rel itself is a link.
func (h *folder) isLink(rel string) bool {
	dir, err := h.resolve(path.Dir(rel))
	if err != nil {
		return false
	}
	st, err := h.root.Lstat(filepath.FromSlash(path.Join(dir, path.Base(rel))))
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

// all reads the whole file through its handle.
func (f *file) all() ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errTooLarge
	}
	return data, err
}

// read is the content of rel; a missing file is empty.
func (h *folder) read(rel string) ([]byte, error) {
	f, err := h.open(rel, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.all()
}

// why puts a refusal in plain words for the status: whose file, and what is
// wrong with it. Any other error becomes otherwise.
func (h *folder) why(p Profile, rel string, err error, otherwise string) error {
	who := p.Name
	if who == "" {
		who = filepath.Base(p.Home)
	}
	rel = filepath.ToSlash(rel)
	if refused(err) {
		if errors.Is(err, errOut) && !h.isLink(rel) {
			rel = path.Dir(rel) // The folder is the link.
		}
		return fmt.Errorf("%s: %s %w", who, shortened(rel), unwrapped(err))
	}
	return fmt.Errorf("%s: %s %s", who, shortened(rel), otherwise)
}

// shortened leaves room for the reason after PowerShell's long path.
func shortened(rel string) string {
	if len(rel) > 24 {
		return path.Base(rel)
	}
	return rel
}

func unwrapped(err error) error {
	for _, known := range []error{errOut, errNotPlain, errNotTheir, errTooLarge} {
		if errors.Is(err, known) {
			return known
		}
	}
	return err
}

// --- taking an edit back -----------------------------------------------------------------------------

// places are the files edits are made in, below a home folder. A ledger names
// a file by its whole path, so this also finds the home folder of an edit an
// earlier version made, even of an account that is gone.
var places = []string{
	".ssh/config", ".bash_history", ".zsh_history",
	"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
	".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
}

func splitPlace(whole string) (home, rel string, ok bool) {
	slashed := filepath.ToSlash(whole)
	for _, rel := range places {
		if home, found := strings.CutSuffix(slashed, "/"+rel); found && home != "" {
			return filepath.FromSlash(home), rel, true
		}
	}
	return "", "", false
}

// openPlaced opens the file of a change to take it back. Versions up to
// 0.2.5-hotfix followed a link out of the home folder. Such an edit is taken
// back too, but only in a plain file that belongs to the user themselves, who
// could cut the lines as well.
func openPlaced(c Change, uid int) (*file, error) {
	home, rel, ok := splitPlace(c.Path)
	if !ok {
		return nil, errOut // No breadcrumb was ever made there.
	}
	h, err := openHome(Profile{Home: home, UID: uid, GID: -1})
	if err != nil {
		return nil, err
	}
	defer h.Close()
	f, err := h.open(rel, os.O_RDWR)
	if !errors.Is(err, errOut) {
		return f, err
	}
	if uid < 0 {
		return nil, errOut
	}
	real, err := filepath.EvalSymlinks(c.Path)
	if err != nil {
		return nil, err
	}
	in, err := os.OpenRoot(filepath.Dir(real))
	if err != nil {
		return nil, err
	}
	if f, err = openIn(in, filepath.Base(real), os.O_RDWR); err != nil {
		return nil, err
	}
	if !ownedBy(f.was, uid) {
		f.Close()
		return nil, errOut
	}
	return f, nil
}

// cut removes the appended bytes again: the last copy of them in the file. A
// file the agent created and that holds nothing else is deleted. It is read
// and written through one handle, so what was checked is what is changed.
func cut(c Change, uid int) error {
	f, err := openPlaced(c, uid)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errLater, err)
	}
	defer f.Close()
	data, err := f.all()
	if err != nil {
		return fmt.Errorf("%w: %w", errLater, err)
	}
	at := bytes.LastIndex(data, []byte(c.Added))
	if at < 0 {
		return errors.New("the added lines are no longer there as written; left as is")
	}
	rest := data[at+len(c.Added):]
	if c.Created && at == 0 && len(rest) == 0 {
		f.File.Close() // Windows deletes no open file.
		// The same file still, in the same folder: a name that leads to
		// another one by now is not ours to delete.
		if now, err := f.in.Lstat(f.name); err != nil || !os.SameFile(now, f.was) {
			return fmt.Errorf("%w: %s was replaced meanwhile", errLater, f.name)
		}
		if err := f.in.Remove(f.name); err != nil {
			return fmt.Errorf("%w: %w", errLater, err)
		}
		return nil
	}
	// The file keeps its owner and mode, and nothing before the lines is
	// written again.
	if _, err := f.WriteAt(rest, int64(at)); err != nil {
		return fmt.Errorf("%w: %w", errLater, err)
	}
	return f.Truncate(int64(at + len(rest)))
}
