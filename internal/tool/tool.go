// Package tool runs the external programs vscbox drives (docker, colima and
// the few Mac tools). Each call is given its whole environment by its caller
// (the cli's: the caller's variables, less a few, with the selected VM's
// DOCKER_CONTEXT among them, which the stubs and docker both read), and the
// program is found on that environment's PATH, not vscbox's own: the two
// differ for compose, whose environment is a short keep list.
//
// A program that cannot be run at all returns standard shell exit statuses
// scripts rely on: 127 when not on PATH, 126 when present but not executable,
// and 128+n when ended by a signal. The message saying so is vscbox's, on
// stderr.
//
// File operations live in internal/fsafe rather than shelling out.
package tool

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
)

// pathOf is PATH in env, "" when it has none. The last one: it is the one
// Go's exec gives the program, so the program is found where it will look.
func pathOf(env []string) string {
	path := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			path = kv[5:]
		}
	}
	return path
}

// The two ways Find fails.
var (
	// ErrNotFound is a program on no directory of PATH.
	ErrNotFound = errors.New("not found on PATH")
	// ErrNotExecutable is a program found only as a file that cannot be
	// run; Find returns its path with it.
	ErrNotExecutable = errors.New("not executable")
)

// Find is where the program name runs from, on path (a PATH value): the
// first executable regular file of that name in PATH's directories. When
// there is none but a regular file that cannot be run was seen, it is that
// file's path and ErrNotExecutable, so a caller can say what is wrong rather
// than "not found". Otherwise ErrNotFound. A name with a slash is not looked
// up: it is that file, made absolute.
//
// An empty or relative PATH entry is skipped, as Go's own exec.LookPath
// refuses a result relative to the working directory (exec.ErrDot): here the
// working directory can be a workspace folder, whose contents are not the
// user's choice of program. exec.LookPath itself is not used because it
// reads vscbox's PATH, not the one the program is given.
func Find(path, name string) (string, error) {
	if strings.Contains(name, "/") {
		p, err := filepath.Abs(name)
		if err != nil {
			return "", ErrNotFound
		}
		if err := runnable(p); err != nil {
			return p, err
		}
		return p, nil
	}
	seen := ""
	for _, d := range filepath.SplitList(path) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		switch runnable(p) {
		case nil:
			return p, nil
		case ErrNotExecutable:
			if seen == "" {
				seen = p
			}
		}
	}
	if seen != "" {
		return seen, ErrNotExecutable
	}
	return "", ErrNotFound
}

// runnable is nil for an executable regular file, ErrNotExecutable for a
// regular file this process cannot execute, and ErrNotFound for anything
// else (nothing there, a directory, a device).
func runnable(p string) error {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return ErrNotFound
	}
	// access(2) rather than the mode bits: it answers for this process's
	// user and groups, which is what exec will check.
	if syscall.Access(p, 1) != nil {
		return ErrNotExecutable
	}
	return nil
}

// Without is env with the named variables taken out: for a call that must
// not see them (docker asked about contexts without the selected one).
func Without(env []string, names ...string) []string {
	res := []string{}
	for _, kv := range env {
		k := kv[:strings.IndexByte(kv+"=", '=')]
		keep := true
		for _, n := range names {
			if k == n {
				keep = false
			}
		}
		if keep {
			res = append(res, kv)
		}
	}
	return res
}

// Cmd is one call of a program.
type Cmd struct {
	Name   string
	Args   []string
	Stdin  io.Reader // nil: the process's own stdin
	Stdout io.Writer // nil: out.Stdout
	Stderr io.Writer // nil: out.Stderr
	// Env is the program's whole environment, and the program is found on
	// its PATH. Required: a call with none is a bug, and panics rather than
	// run the program with no environment, or with vscbox's own.
	Env []string
	// Dir is the working directory the program starts in; "" for vscbox's.
	Dir string
}

// Run runs it and returns its exit status: the program's own, 127 when it
// is not on PATH, 126 when it cannot be run (each with vscbox's message on
// the call's stderr), 128+n when a signal ended it.
func (c Cmd) Run() int {
	x, se, code := c.prepare()
	if x == nil {
		return code
	}
	begin()
	err := x.Run()
	end(err)
	return status(err, c.Name, x.Path, se)
}

// prepare is the exec.Cmd for c, or nil and the status (127 or 126) when
// the program cannot be found or run, its message said.
func (c Cmd) prepare() (*exec.Cmd, io.Writer, int) {
	so, se := c.Stdout, c.Stderr
	if so == nil {
		so = out.Stdout
	}
	if se == nil {
		se = out.Stderr
	}
	if c.Env == nil {
		panic("tool: " + c.Name + " run with no environment")
	}
	p, err := Find(pathOf(c.Env), c.Name)
	switch {
	case errors.Is(err, ErrNotExecutable):
		io.WriteString(se, "vscbox: cannot run "+c.Name+": "+p+" is not executable\n")
		return nil, se, 126
	case err != nil && strings.Contains(c.Name, "/"):
		io.WriteString(se, "vscbox: cannot run "+c.Name+": not found\n")
		return nil, se, 127
	case err != nil:
		io.WriteString(se, "vscbox: cannot run "+c.Name+": not found on PATH\n")
		return nil, se, 127
	}
	x := exec.Command(p, c.Args...)
	// The name as the caller gave it, not the path found: what the
	// program sees as its own name.
	x.Args[0] = c.Name
	x.Env = append([]string{}, c.Env...)
	x.Dir = c.Dir
	x.Stdin = c.Stdin
	if x.Stdin == nil {
		x.Stdin = os.Stdin
	}
	x.Stdout, x.Stderr = so, se
	return x, se, 0
}

// Start starts it and returns a wait for its status, for a caller that runs
// something else while it runs (the right side of a pipe vscbox itself
// feeds). Everything the call reads of vscbox's state is read here, before
// Start returns.
func (c Cmd) Start() (wait func() int) {
	x, se, code := c.prepare()
	if x == nil {
		return func() int { return code }
	}
	if err := x.Start(); err != nil {
		st := status(err, c.Name, x.Path, se)
		return func() int { return st }
	}
	// Waited for from the start: it is one side of a pipe, and a ctrl-C
	// while vscbox's side runs is held until the program has ended.
	begin()
	return func() int {
		err := x.Wait()
		end(err)
		return status(err, c.Name, x.Path, se)
	}
}

// status is a program's end as an exit status: its code, or 128+n for a
// signal. A program found but not started (exec refused it: no #! line, a
// wrong architecture) is 126, with the reason.
func status(err error, name, p string, se io.Writer) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	io.WriteString(se, "vscbox: cannot run "+name+" ("+p+"): "+out.ErrText(err)+"\n")
	return 126
}

// Pipe runs a and b at once, a's stdout the write end of
// a pipe whose read end is b's stdin, so that b ending early closes the pipe
// under a (a write error, or SIGPIPE). The two statuses, a's then b's.
func Pipe(a, b Cmd) (int, int) {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	a.Stdout, b.Stdin = w, r
	xa, sea, ca := a.prepare()
	xb, seb, cb := b.prepare()
	var ea, eb error
	begin()
	if xb != nil {
		eb = xb.Start()
	}
	r.Close()
	if xa != nil {
		ea = xa.Start()
	}
	w.Close()
	if xa != nil {
		if ea == nil {
			ea = xa.Wait()
		}
		ca = status(ea, a.Name, xa.Path, sea)
	}
	if xb != nil {
		if eb == nil {
			eb = xb.Wait()
		}
	}
	// The whole pipeline counts: any of it killed by SIGINT.
	end(ea, eb)
	if xb != nil {
		cb = status(eb, b.Name, xb.Path, seb)
	}
	return ca, cb
}

var devnull = func() *os.File {
	f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		panic(err)
	}
	return f
}()

// Devnull is /dev/null, for a call's stream that goes nowhere.
func Devnull() *os.File { return devnull }

// Quiet is whether the program succeeded in env, its output discarded.
func Quiet(env []string, name string, args ...string) bool {
	return Cmd{Name: name, Args: args, Env: env, Stdout: devnull, Stderr: devnull}.Run() == 0
}

// Output is a program's output in env, its stderr discarded: what it
// printed, Trimmed, and its status as an error (out.StatusOf).
func Output(env []string, name string, args ...string) (string, error) {
	var b bytes.Buffer
	code := Cmd{Name: name, Args: args, Env: env, Stdout: &b, Stderr: devnull}.Run()
	return Trimmed(b.String()), out.StatusOf(code)
}

// OutputErr is the same with stderr left where it was.
func OutputErr(env []string, name string, args ...string) (string, error) {
	var b bytes.Buffer
	code := Cmd{Name: name, Args: args, Env: env, Stdout: &b}.Run()
	return Trimmed(b.String()), out.StatusOf(code)
}

// Trimmed is the part of a program's output vscbox uses as a value: NUL bytes
// and trailing newlines dropped, as callers expect.
func Trimmed(s string) string {
	return strings.TrimRight(strings.ReplaceAll(s, "\x00", ""), "\n")
}
