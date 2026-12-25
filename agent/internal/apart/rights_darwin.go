package apart

import (
	"errors"
	"os"
	"syscall"
)

// able says why the decoys cannot be kept apart here.
func able() error {
	if os.Geteuid() != 0 {
		return errors.New("it does not run as root, so its decoys have no more rights to lose")
	}
	return nil
}

func setIDs(id int) error {
	if err := syscall.Setgid(id); err != nil {
		return err
	}
	return syscall.Setuid(id) // From root: the real, effective and saved one.
}
