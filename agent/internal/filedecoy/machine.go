// Package filedecoy places a plan's decoy files on this machine, checks them
// for drift, reports drift and opens as wire.Events, and restores them.
//
// Each file and the open watcher have one explicit state, and every change of
// state goes through a transition function backed by a table: there are no
// flags whose combination implies a state.
package filedecoy

import "fmt"

// status is a decoy file's state. Both failed states are reported as the
// wire's "failed"; they differ in how they are retried.
//
// drifted and restoring exist only inside one locked Check (or Reconcile):
// a report or a watcher never sees them, but the moves still go through the
// table so a repair cannot skip its event.
type status string

const (
	absent    status = "absent"    // not yet written by this manager (a decoy from before a restart may stand)
	present   status = "present"   // written and, at the last check, intact
	drifted   status = "drifted"   // a change was seen and its event emitted
	restoring status = "restoring" // being rewritten after drift
	// failedToPlace: a placement at a path the agent does not hold could not
	// be written; it is retried as a placement, which never overwrites a file
	// the agent did not place.
	failedToPlace status = "failed-to-place"
	// failedToRestore: a rewrite at a path the agent holds could not be
	// written; it is retried as a restore, with no new event.
	failedToRestore status = "failed-to-restore"
)

// wire is the state's value in the sync report.
func (s status) wire() string {
	if s == failedToPlace || s == failedToRestore {
		return "failed"
	}
	return string(s)
}

// trigger is what happened to a decoy file.
type trigger string

const (
	placed       trigger = "placed"        // a placement (first or retried) succeeded
	rewritten    trigger = "rewritten"     // the plan changed the content and it was rewritten
	driftSeen    trigger = "drift-seen"    // a check, or the first placement after a restart, found a change and emitted it
	restoreBegun trigger = "restore-begun" // the rewrite after drift starts
	restored     trigger = "restored"      // a restore (after drift, or retried) succeeded
	writeFailed  trigger = "write-failed"  // a write failed
)

var allStatuses = []status{absent, present, drifted, restoring, failedToPlace, failedToRestore}
var allTriggers = []trigger{placed, rewritten, driftSeen, restoreBegun, restored, writeFailed}

// fileTable is every legal move. Anything else is a bug. A write that fails
// before the agent holds the path is retried as a placement; once it holds
// the path, as a restore. An absent file whose path holds the agent's own
// recorded decoy from before a restart, deleted or changed since, drifts
// like a present one.
var fileTable = map[status]map[trigger]status{
	absent:          {placed: present, driftSeen: drifted, writeFailed: failedToPlace},
	present:         {rewritten: present, driftSeen: drifted, writeFailed: failedToRestore},
	drifted:         {restoreBegun: restoring, writeFailed: failedToRestore},
	restoring:       {restored: present, writeFailed: failedToRestore},
	failedToPlace:   {placed: present, writeFailed: failedToPlace},
	failedToRestore: {restored: present, writeFailed: failedToRestore},
}

// transition returns the state after t. An illegal move returns from
// unchanged and an error.
func transition(from status, t trigger) (status, error) {
	if to, ok := fileTable[from][t]; ok {
		return to, nil
	}
	return from, fmt.Errorf("filedecoy: illegal file move %s --%s-->", from, t)
}

// watchStatus is the open watcher's state. Its values are the wire's.
type watchStatus string

const (
	watchOff         watchStatus = "off"         // not started (or no watcher on this build)
	watchStarting    watchStatus = "starting"    // acquiring privileges and arming
	watchWatching    watchStatus = "watching"    // opens of the current paths are reported
	watchUnavailable watchStatus = "unavailable" // cannot watch here; a capability gap, not a crash
)

// watchTrigger is what happened to the watcher.
type watchTrigger string

const (
	watchStart   watchTrigger = "start"   // begin, or retry after unavailable
	watchArmed   watchTrigger = "armed"   // the current paths are armed
	watchRefused watchTrigger = "refused" // the OS refused (privileges, policy, unsupported)
	watchStop    watchTrigger = "stop"    // shut down
	// watchDisarmed: the group is up but nothing is marked (no decoy
	// folder, or none could be found); the watcher waits in starting.
	watchDisarmed watchTrigger = "disarmed"
)

var allWatchStatuses = []watchStatus{watchOff, watchStarting, watchWatching, watchUnavailable}
var allWatchTriggers = []watchTrigger{watchStart, watchArmed, watchDisarmed, watchRefused, watchStop}

var watchTable = map[watchStatus]map[watchTrigger]watchStatus{
	watchOff:         {watchStart: watchStarting, watchStop: watchOff},
	watchStarting:    {watchArmed: watchWatching, watchDisarmed: watchStarting, watchRefused: watchUnavailable, watchStop: watchOff},
	watchWatching:    {watchArmed: watchWatching, watchDisarmed: watchStarting, watchRefused: watchUnavailable, watchStop: watchOff},
	watchUnavailable: {watchStart: watchStarting, watchStop: watchOff},
}

// transitionWatch returns the watcher's state after t. An illegal move
// returns from unchanged and an error.
func transitionWatch(from watchStatus, t watchTrigger) (watchStatus, error) {
	if to, ok := watchTable[from][t]; ok {
		return to, nil
	}
	return from, fmt.Errorf("filedecoy: illegal watcher move %s --%s-->", from, t)
}
