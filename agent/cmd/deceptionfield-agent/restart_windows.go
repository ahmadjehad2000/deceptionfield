//go:build windows

package main

import "errors"

// restart cannot replace the process on Windows. As a service the agent
// returns ErrRestart from the SCM handler instead, which the SCM's failure
// actions answer by starting the new binary; a console run stops here.
func restart() error {
	return errors.New("run: the agent was updated or rolled back; start it again to run the new binary")
}
