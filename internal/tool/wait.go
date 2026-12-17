package tool

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// A SIGINT that reaches vscbox while it waits for a program it runs is held
// until the program has ended, and decided then. ctrl-C reaches the whole
// process group: if the program died of SIGINT too, vscbox acts on it (the
// exit hooks, then death by SIGINT); if it ended any other way, the program
// dealt with it, and vscbox goes on. So an editor that takes ctrl-C as a key
// keeps vscbox running, and `down` releases the workspace lock only once
// compose has stopped, never while it is still changing the workspace. A
// `kill -INT` to vscbox alone while `egress` follows the log is ignored, and
// vscbox ends when the log does, with its status.
//
// Every other signal acts at once, program or no program.
var (
	waitMu  sync.Mutex
	waiting int  // programs being waited for
	heldINT bool // a SIGINT arrived while one was
	// woken carries a held SIGINT to an end that is waiting for one: the
	// group's SIGINT reaches the program and vscbox at the same moment, and
	// the program's death can be seen first.
	woken = make(chan struct{}, 1)
	// endedOK is when the last program waited for ended other than by
	// SIGINT, while nothing else was waited for; zero once one died of it.
	endedOK time.Time
)

// inFlight is how long a SIGINT sent to the whole process group can take to
// reach vscbox's handler after the same signal reached the program: the
// runtime takes it at once, but the goroutine that asks HoldINT has to be
// scheduled, and on a loaded machine that can come after the program has
// already taken ctrl-C, ended, and been reaped.
const inFlight = 200 * time.Millisecond

// OnHeldINT is what a held SIGINT does once it is acted on: cli's handler,
// which runs the exit hooks and dies by SIGINT. It does not return. Nil does
// nothing, for tests.
var OnHeldINT func()

// HoldINT is asked by the signal handler on a SIGINT: whether it is held,
// because a program is being waited for, or dropped, because one has just
// ended normally and this is the ctrl-C it took. False means act on it now.
//
// The drop closes a race: a compose that traps ctrl-C and exits 0 can be
// reaped, and the wait ended, before vscbox's handler sees the same SIGINT;
// with nothing waited for, vscbox would then die of a ctrl-C its program
// had dealt with (`down --porcelain` released the lock and printed no
// result). The cost is that a ctrl-C meant for vscbox, pressed within
// inFlight of a program ending normally, is dropped and has to be pressed
// again. One that ended by SIGINT leaves no such window: a SIGINT after it
// acts at once.
func HoldINT() bool {
	waitMu.Lock()
	defer waitMu.Unlock()
	if waiting == 0 {
		return !endedOK.IsZero() && time.Since(endedOK) < inFlight
	}
	heldINT = true
	select {
	case woken <- struct{}{}:
	default:
	}
	return true
}

// begin marks a wait for a program starting; end, its end, with how each
// program waited for ended.
func begin() {
	waitMu.Lock()
	waiting++
	waitMu.Unlock()
}

func end(errs ...error) {
	byINT := false
	for _, e := range errs {
		byINT = byINT || diedOf(e, syscall.SIGINT)
	}
	if byINT {
		waitMu.Lock()
		h := heldINT
		waitMu.Unlock()
		if !h {
			// The program died of SIGINT; vscbox's own may still be on its
			// way through the runtime. Not one, after this, means the program
			// alone was sent it, and vscbox goes on.
			select {
			case <-woken:
			case <-time.After(inFlight):
			}
		}
	}
	waitMu.Lock()
	waiting--
	act := byINT && heldINT
	switch {
	case byINT:
		endedOK = time.Time{}
	case waiting == 0:
		endedOK = time.Now()
	}
	if waiting == 0 {
		heldINT = false
		select {
		case <-woken:
		default:
		}
	}
	waitMu.Unlock()
	if act && OnHeldINT != nil {
		OnHeldINT()
	}
}

// diedOf says whether a program's end, as exec reports it, was death by s.
func diedOf(err error, s syscall.Signal) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == s
}
