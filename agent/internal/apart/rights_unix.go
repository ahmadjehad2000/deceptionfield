//go:build linux || darwin

package apart

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
)

const rootDir = "/"

func environment() []string { return nil }

// Nobody's own: users in this range are neither people nor services on a Linux
// or a Mac, so the decoys share theirs with no other program.
const firstUser, lastUser = 60701, 60799

func freeUser() (int, error) {
	for id := firstUser; id <= lastUser; id++ {
		text := strconv.Itoa(id)
		_, userErr := user.LookupId(text)
		_, groupErr := user.LookupGroupId(text)
		var noUser user.UnknownUserIdError
		var noGroup user.UnknownGroupIdError
		if errors.As(userErr, &noUser) && errors.As(groupErr, &noGroup) {
			return id, nil
		}
	}
	return 0, errors.New("no user number is free for them")
}

// become makes this process the user id and nothing else, for good.
func become(id int) error {
	if err := syscall.Setgroups([]int{id}); err != nil {
		return fmt.Errorf("their process kept its groups: %w", err)
	}
	if err := setIDs(id); err != nil {
		return fmt.Errorf("their process kept its user: %w", err)
	}
	if os.Getuid() != id || os.Geteuid() != id || os.Getgid() != id || os.Getegid() != id || syscall.Setuid(0) == nil {
		return errors.New("their process could take its rights back")
	}
	return nil
}

func dropRights() error {
	id, err := freeUser()
	if err != nil {
		return err
	}
	_ = time.Now().Local().String() // Reads the time zone while it still can.
	// An empty folder is all it sees of the disk: no program to start, no file
	// to read. A service from before this has no right to do that, or to any
	// of this (able).
	if err := emptyRoot(); err != nil {
		return err
	}
	return become(id)
}

// emptyRoot makes a new, empty, removed folder the root of what this process
// sees.
func emptyRoot() error {
	dir, err := os.MkdirTemp("", "df-")
	if err != nil {
		return fmt.Errorf("their process has no folder of its own: %w", err)
	}
	if err := syscall.Chroot(dir); err != nil {
		os.Remove(dir)
		return fmt.Errorf("their process still sees the disk: %w%s", err, whatToDo)
	}
	// The old working folder is /, outside: through it, and only through it, the
	// now empty root can still be removed. Then the way out is closed.
	os.Remove("." + dir)
	return os.Chdir("/")
}

// start runs cmd with two sockets to this process: one to talk over, and one
// that passes the decoys' own sockets.
func start(cmd *exec.Cmd) (io.ReadWriteCloser, *net.UnixConn, error) {
	talk, theirTalk, err := pair()
	if err != nil {
		return nil, nil, err
	}
	defer theirTalk.Close()
	pass, theirPass, err := pair()
	if err != nil {
		talk.Close()
		return nil, nil, err
	}
	defer theirPass.Close()
	cmd.ExtraFiles = []*os.File{theirTalk, theirPass}
	if err := cmd.Start(); err != nil {
		talk.Close()
		pass.Close()
		return nil, nil, err
	}
	return talk, pass, nil
}

// pair is two connected sockets, the second as a file for another process.
func pair() (*net.UnixConn, *os.File, error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "agent"), os.NewFile(uintptr(fds[1]), "decoys")
	defer ours.Close()
	c, err := net.FileConn(ours)
	if err != nil {
		theirs.Close()
		return nil, nil, err
	}
	return c.(*net.UnixConn), theirs, nil
}

// inherited are the sockets start gave this process.
func inherited() (io.ReadWriteCloser, *net.UnixConn, error) {
	var out [2]*net.UnixConn
	for i := range out {
		f := os.NewFile(uintptr(3+i), "agent")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			return nil, nil, errors.New("only the agent starts this")
		}
		u, ok := c.(*net.UnixConn)
		if !ok {
			return nil, nil, errors.New("only the agent starts this")
		}
		out[i] = u
	}
	return out[0], out[1], nil
}

// open opens s and passes it on.
func open(to *net.UnixConn, s listener.Socket) error {
	var f *os.File
	if s.Network == "tcp" {
		l, err := listener.System{}.Listen(s)
		if err != nil {
			return err
		}
		defer l.Close()
		f, err = l.(*net.TCPListener).File()
		if err != nil {
			return err
		}
	} else {
		p, err := listener.System{}.Packet(s)
		if err != nil {
			return err
		}
		defer p.Close()
		f, err = p.(*net.UDPConn).File()
		if err != nil {
			return err
		}
	}
	defer f.Close()
	to.SetWriteDeadline(time.Now().Add(askTime))
	_, _, err := to.WriteMsgUnix([]byte{1}, syscall.UnixRights(int(f.Fd())), nil)
	return err
}

// receive takes the socket open passed.
func receive(from *net.UnixConn) (*os.File, error) {
	b, oob := make([]byte, 1), make([]byte, syscall.CmsgSpace(4))
	from.SetReadDeadline(time.Now().Add(askTime))
	_, n, _, _, err := from.ReadMsgUnix(b, oob)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:n])
	if err != nil || len(messages) != 1 {
		return nil, errors.New("apart: no socket came")
	}
	fds, err := syscall.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		return nil, errors.New("apart: no socket came")
	}
	syscall.CloseOnExec(fds[0])
	return os.NewFile(uintptr(fds[0]), "socket"), nil
}
