package cli

import (
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
)

// trapped are the signals whose default action ends the process and that
// vscbox catches. Each runs the exit hooks (the workspace lock released, a
// temporary file removed, the terminal's echo put back) and then vscbox dies
// of the signal itself, so its parent sees death by that signal, as from any
// program that has no handler, and not an exit status of 128+n. This ensures
// a command interrupted by ctrl-C, kill or a closed terminal never leaves the
// workspace locked.
//
// SIGPIPE is left out: the Go runtime already dies of a write to a closed
// stdout or stderr, and catching it would turn every closed pipe to a
// program vscbox feeds into a signal here. Only a SIGPIPE sent by kill is
// ignored.
//
// SIGILL, SIGBUS and SIGSEGV are left out: the Go runtime takes one sent by
// kill for a fault of its own on macOS, prints its stacks and exits 2,
// before os/signal could deliver it. Only a deliberate kill sends one.
var trapped = []syscall.Signal{
	syscall.SIGHUP, syscall.SIGINT, syscall.SIGTRAP, syscall.SIGABRT,
	syscall.SIGEMT, syscall.SIGFPE, syscall.SIGSYS, syscall.SIGALRM, syscall.SIGTERM,
	syscall.SIGXCPU, syscall.SIGXFSZ, syscall.SIGVTALRM,
	syscall.SIGUSR1, syscall.SIGUSR2,
}

// untrapped are signals that end vscbox at once, no hook run: SIGQUIT
// (ctrl-\) is the user's way to stop a program without its cleanup. The lock
// it leaves names its holder, so the next command reclaims it. The Go runtime
// would print every goroutine's stack and exit 2 instead, so the default
// action is put back first (dieOf).
//
// Not here, and left to the runtime as they are: SIGPROF, which the runtime
// uses itself; SIGKILL and SIGSTOP, which cannot be caught; and the signals
// whose default action is not to end the process (SIGCHLD, SIGWINCH, SIGURG,
// SIGCONT, SIGINFO, SIGIO, SIGTSTP, SIGTTIN, SIGTTOU).
var untrapped = []syscall.Signal{syscall.SIGQUIT}

// handleSignals catches the signals above, for the length of a command.
// A signal ignored when vscbox started stays ignored: nohup's SIGHUP, and a
// background job's SIGINT and SIGQUIT, are its caller's choice.
func handleSignals() (stop func()) {
	ch := make(chan os.Signal, 1)
	for _, set := range [][]syscall.Signal{trapped, untrapped} {
		for _, s := range set {
			if !signal.Ignored(s) {
				signal.Notify(ch, s)
			}
		}
	}
	tool.OnHeldINT = func() { trap(syscall.SIGINT) }
	go func() {
		for s := range ch {
			n := s.(syscall.Signal)
			switch {
			case n == syscall.SIGQUIT:
				dieOf(n)
			case n == syscall.SIGINT && tool.HoldINT():
				// Waiting for a program: decided when it ends (tool's wait.go).
			default:
				trap(n)
			}
		}
	}()
	return func() { signal.Stop(ch) }
}

// trap runs the exit hooks for signal s, then dies of s.
func trap(s syscall.Signal) {
	out.RunExitHooks()
	dieOf(s)
}

// dieOf ends the process by signal s, as a program with no handler for it
// dies: the default action put back, then s sent to itself. signal.Reset is not
// enough: it gives s back to the Go runtime, which ignores most signals
// (SIGALRM, SIGUSR1) and prints its stacks for others (SIGQUIT), so the
// default action is set with sigaction itself. Darwin's sigaction system call
// takes struct __sigaction: the handler, the trampoline (unused for SIG_DFL),
// the mask and the flags.
func dieOf(s syscall.Signal) {
	var sa struct {
		handler, tramp uintptr
		mask           uint32
		flags          int32
	}
	syscall.RawSyscall(syscall.SYS_SIGACTION, uintptr(s), uintptr(unsafe.Pointer(&sa)), 0)
	syscall.Kill(os.Getpid(), s)
	// The signal is delivered on the way out of kill. Should it somehow not
	// be (blocked on every thread), exit with the status a shell reports
	// for it.
	time.Sleep(time.Second)
	os.Exit(128 + int(s))
}
