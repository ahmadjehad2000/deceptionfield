// Package winsvc runs the agent as a native Windows service: an explicit
// service state machine, a controller that drives the agent through it, and
// the service control manager (SCM) calls in advapi32, without
// golang.org/x/sys.
package winsvc

import "fmt"

// State is the service state as reported to the SCM.
type State string

const (
	Stopped      State = "stopped"
	StartPending State = "start_pending"
	Running      State = "running"
	StopPending  State = "stop_pending"
)

// Event moves the service between states.
type Event string

const (
	EventStart   Event = "start"   // the SCM started the service
	EventStarted Event = "started" // the agent is running
	EventStop    Event = "stop"    // STOP or SHUTDOWN was asked
	EventExited  Event = "exited"  // the agent returned
)

// transitions is the whole service lifecycle:
//
//	stopped → start_pending → running → stop_pending → stopped
//
// plus the early exits: a stop asked while starting, and the agent returning
// before or without a stop.
var transitions = map[State]map[Event]State{
	Stopped:      {EventStart: StartPending},
	StartPending: {EventStarted: Running, EventStop: StopPending, EventExited: Stopped},
	Running:      {EventStop: StopPending, EventExited: Stopped},
	StopPending:  {EventExited: Stopped},
}

// Next returns the state ev leads to from from, or from and an error when
// the move is not in the table.
func Next(from State, ev Event) (State, error) {
	if to, ok := transitions[from][ev]; ok {
		return to, nil
	}
	return from, fmt.Errorf("winsvc: no move from %s on %s", from, ev)
}

// Win32 is the SERVICE_STATUS dwCurrentState value for s.
func (s State) Win32() uint32 {
	switch s {
	case Stopped:
		return 1 // SERVICE_STOPPED
	case StartPending:
		return 2 // SERVICE_START_PENDING
	case StopPending:
		return 3 // SERVICE_STOP_PENDING
	case Running:
		return 4 // SERVICE_RUNNING
	}
	return 0
}
