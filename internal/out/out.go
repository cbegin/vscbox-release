// Package out is how vscbox speaks: colour, the say/ok/warn lines, the exit
// classes and the errors that carry them (ExitError), the --porcelain
// records, and the exit hooks that clean up however the
// process ends.
//
// Its state is process-wide: there is one stdout, one porcelain mode and one
// set of exit hooks per run.
package out

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// The colours, empty unless stdout is a terminal and NO_COLOR is empty or
// unset. Read once at start, and cleared for porcelain mode.
var CReset, CDim, CRed, CGrn, CYel, CBld string

// Stdout and Stderr are where the command's own output goes: the process's
// own, or in porcelain mode the stream Filter reads.
var (
	Stdout *os.File = os.Stdout
	Stderr *os.File = os.Stderr
)

// InitColour turns colour on when stdout is a terminal and noColor (NO_COLOR
// as vscbox was started with it) is empty.
func InitColour(noColor string) {
	if isTerminal(os.Stdout) && noColor == "" {
		CReset, CDim, CRed = "\033[0m", "\033[2m", "\033[31m"
		CGrn, CYel, CBld = "\033[32m", "\033[33m", "\033[1m"
	} else {
		ClearColour()
	}
}

// ClearColour turns colour off.
func ClearColour() { CReset, CDim, CRed, CGrn, CYel, CBld = "", "", "", "", "", "" }

// isTerminal is test(1)'s -t: isatty(3), which asks the terminal driver.
// A character device is not enough (/dev/null is one).
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&t)))
	return e == 0
}

// Say is the text and a newline, on stdout.
func Say(s string) { io.WriteString(Stdout, s+"\n") }

// Sayf is Say with a format.
func Sayf(format string, a ...any) { Say(fmt.Sprintf(format, a...)) }

// Ok is a green tick and the text, on stdout.
func Ok(s string) { io.WriteString(Stdout, CGrn+"✓"+CReset+" "+s+"\n") }

// Warn is a yellow ! and the text on stderr, or a warn record in porcelain
// mode.
func Warn(s string) {
	if Porcelain {
		RecTo(2, "warn", s)
		return
	}
	io.WriteString(Stderr, CYel+"!"+CReset+" "+s+"\n")
}

// --------------------------------------------------------------- exit codes ---

// Exit classes. The class is the contract; the wording
// stays free to change.
const (
	Failed    = "failed"
	Usage     = "usage"
	Refused   = "refused"
	Busy      = "busy"
	Conflict  = "conflict"
	NotFound  = "notfound"
	Cancelled = "cancelled"
	Locked    = "locked"
)

// ClassCode is a class's exit code, 1 for one it does not know.
func ClassCode(class string) int {
	switch class {
	case Usage:
		return 2
	case Refused:
		return 3
	case Busy:
		return 4
	case Conflict:
		return 5
	case NotFound:
		return 6
	case Cancelled:
		return 7
	case Locked:
		return 8
	}
	return 1
}

// CodeClass is the class an exit code reports.
func CodeClass(code int) string {
	switch code {
	case 0:
		return "done"
	case 2:
		return Usage
	case 3:
		return Refused
	case 4:
		return Busy
	case 5:
		return Conflict
	case 6:
		return NotFound
	case 7:
		return Cancelled
	case 8:
		return Locked
	}
	return Failed
}

// ----------------------------------------------------------------- porcelain ---

// Porcelain is --porcelain: output as records. Nonce prefixes every record
// vscbox writes itself, so that the filter can tell them from a line the box
// controls (a build log, a container log) that imitates one. Random per run,
// never exported.
var (
	Porcelain bool
	Nonce     string
)

// Pfield is pfield: one field — tabs and newlines as a space, carriage returns
// dropped, and an empty field as "-".
func Pfield(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\t", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	if v == "" {
		return "-"
	}
	return v
}

// Rec is rec: one record on stdout.
func Rec(kind string, fields ...string) { RecTo(1, kind, fields...) }

// RecTo writes one record on stdout (1) or stderr (2).
func RecTo(fd int, kind string, fields ...string) {
	var b strings.Builder
	b.WriteString(Nonce)
	b.WriteString(kind)
	for _, f := range fields {
		b.WriteByte('\t')
		b.WriteString(Pfield(f))
	}
	b.WriteByte('\n')
	w := Stdout
	if fd == 2 {
		w = Stderr
	}
	io.WriteString(w, b.String())
}

// Diag is a diagnostic about the system rather than a refusal: a file that
// could not be read or written, a folder that could not be entered. It is
// "vscbox: " and the text, on stderr, in every mode.
func Diag(s string) { io.WriteString(Stderr, "vscbox: "+s+"\n") }

// Quiet is f with its stderr discarded.
func Quiet(f func()) {
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		f()
		return
	}
	saved := Stderr
	Stderr = devnull
	defer func() { Stderr = saved; devnull.Close() }()
	f()
}

// ----------------------------------------------------------------- exit hooks ---

var (
	hooks   []func()
	hooksMu sync.Mutex
)

// OnExit runs f when the process exits, however it exits. Hooks
// run in the order they were added.
func OnExit(f func()) {
	hooksMu.Lock()
	hooks = append(hooks, f)
	hooksMu.Unlock()
}

// RunExitHooks runs each hook once, a failing one not stopping the rest.
//
// A signal runs them from a goroutine of its own while the command's may be
// running them too (it has just ended): the second caller waits for the first
// to finish, and finds nothing left, so the process never ends part-way
// through a hook (a lock released, its directory still there). The hooks are
// taken under hooksMu and run outside it, with hooksRun marking the run: a
// hook that runs a program can meet a held SIGINT (ctrl-C), whose handler
// calls this again from inside the hook. That call returns at once rather
// than waiting on itself, so the signal's handler goes on to end the process
// by the signal, with what is left of the hooks not run.
func RunExitHooks() {
	runHooks(func() []func() { hs := hooks; hooks = nil; return hs }, false)
}

// hooksRun is closed when the run of hooks under way ends, and nil when none
// is; hooksBy is the goroutine running them.
var (
	hooksRun chan struct{}
	hooksBy  uint64
)

// runHooks runs the hooks take returns (called with hooksMu held), once no
// other goroutine is running hooks. From the goroutine already running them,
// a nested run (a Scope's own, inside a hook) runs at once, and an exit
// (RunExitHooks) does nothing.
func runHooks(take func() []func(), nested bool) {
	me := goid()
	hooksMu.Lock()
	for hooksRun != nil {
		ch, by := hooksRun, hooksBy
		if by == me {
			hs := take()
			hooksMu.Unlock()
			if nested {
				callHooks(hs)
			}
			return
		}
		hooksMu.Unlock()
		<-ch
		hooksMu.Lock()
	}
	hs := take()
	ch := make(chan struct{})
	hooksRun, hooksBy = ch, me
	hooksMu.Unlock()
	defer func() {
		hooksMu.Lock()
		hooksRun = nil
		close(ch)
		hooksMu.Unlock()
	}()
	callHooks(hs)
}

func callHooks(hs []func()) {
	for _, h := range hs {
		func() {
			defer func() { recover() }()
			h()
		}()
	}
}

// goid is the running goroutine's id, read from its stack's first line
// ("goroutine 7 [running]:"). Go gives no other way to tell that a call came
// from the goroutine already running the hooks.
func goid() uint64 {
	var b [64]byte
	n := runtime.Stack(b[:], false)
	f := strings.Fields(string(b[:n]))
	if len(f) < 2 {
		return 0
	}
	id, _ := strconv.ParseUint(f[1], 10, 64)
	return id
}

// Scope marks the exit hooks registered so far. The function it returns
// runs, at once, the hooks registered since: the scope's own (a lock taken
// inside it released when it ends), and leaves the earlier ones for the
// exit. `defer out.Scope()()`.
func Scope() func() {
	hooksMu.Lock()
	n := len(hooks)
	hooksMu.Unlock()
	return func() {
		// Under the same guard as RunExitHooks: a signal's run of the
		// hooks waits for these, and then runs the rest.
		runHooks(func() []func() {
			var mine []func()
			if len(hooks) > n {
				mine = hooks[n:]
				hooks = hooks[:n]
			}
			return mine
		}, true)
	}
}
