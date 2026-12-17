// Package cli is the one place the web console runs a program, and the one
// program it runs is vscbox. Every check, every refusal and
// every write stays in vscbox; this package starts it with an argument
// vector — never a shell — a fixed environment, and the request's bytes on
// stdin, then reads its --porcelain records.
//
// A source-level test fails if any other package imports os/exec.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Version is the porcelain format this server was built for. A vscbox that
// prints another is refused rather than half-understood.
const Version = "1"

// Runner starts vscbox.
type Runner struct {
	// Vscbox is the absolute path of the vscbox that started this server:
	// `vscbox ui` passes its own path, so the server runs exactly that one.
	Vscbox string
	// Home and Path are passed through; VscboxHome is passed as VSCBOX_HOME
	// when set (matching `vscbox ui --vscbox-home`). Nothing else of the
	// server's own environment is passed.
	Home       string
	VscboxHome string
	Path       string
}

// Env is the whole environment vscbox runs with. Environment variables are
// vscbox's top config layer, so passing the server's own through would let a
// variable exported in the shell that started `vscbox ui` quietly override
// every workspace's config — and the console would show the file's value
// while running with another.
func (r Runner) Env() []string {
	env := []string{
		"PATH=" + r.Path,
		"HOME=" + r.Home,
		"NO_COLOR=1",
		"TERM=dumb",
	}
	if r.VscboxHome != "" {
		env = append(env, "VSCBOX_HOME="+r.VscboxHome)
	}
	return env
}

// Record is one porcelain line: its kind and its fields.
type Record struct {
	Kind   string   `json:"kind"`
	Fields []string `json:"fields"`
}

// Result is what one command said and how it ended.
type Result struct {
	Records []Record
	Code    int
	Class   string
	Reason  string
	// Content is the bytes `file get` sent after its `file` record.
	Content []byte
}

// Err reports a non-zero result as an error carrying its class.
func (r Result) Err() error {
	if r.Code == 0 {
		return nil
	}
	return &CommandError{Code: r.Code, Class: r.Class, Reason: r.Reason, Records: r.Records}
}

// CommandError is a vscbox command that ended with a non-zero code.
type CommandError struct {
	Code    int
	Class   string
	Reason  string
	Records []Record
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("vscbox: %s (%d): %s", e.Class, e.Code, e.Reason)
}

// Of returns the records of one kind.
func (r Result) Of(kind string) []Record {
	var out []Record
	for _, rec := range r.Records {
		if rec.Kind == kind {
			out = append(out, rec)
		}
	}
	return out
}

// Command builds the exec.Cmd for one vscbox invocation. It is the only
// constructor of a process in the whole server: argv is vscbox's path and
// the arguments exactly as given, each one argument whatever it contains.
func (r Runner) Command(ctx context.Context, args []string, stdin []byte) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.Vscbox, args...)
	cmd.Env = r.Env()
	cmd.Dir = r.Home
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	// Its own process group, so stopping a job reaches everything it started,
	// and a ctrl-C in the terminal running the server does not reach the jobs
	// before the server decides what to do with them.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// A cancelled context interrupts, as ctrl-C would, rather than killing.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGINT) }
	return cmd
}

// Run runs one command to its end with --porcelain and parses what it said.
func (r Runner) Run(ctx context.Context, args []string, stdin []byte) (Result, error) {
	args = append(append([]string{}, args...), "--porcelain")
	cmd := r.Command(ctx, args, stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard // porcelain mode writes nothing there but a crash of vscbox itself
	runErr := cmd.Run()
	res, perr := Parse(&out, len(args) > 2 && args[0] == "file" && args[2] == "get")
	if perr != nil {
		return res, perr
	}
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return res, runErr
	}
	return res, nil
}

func validateFDFlag(fdFlag string, fdPayload []byte) error {
	switch fdFlag {
	case "":
		if len(fdPayload) > 0 {
			return errors.New("fd payload requires --vault-fd or --passphrase-fd")
		}
		return nil
	case "--vault-fd", "--passphrase-fd":
		return nil
	default:
		return fmt.Errorf("unsupported fd flag %q", fdFlag)
	}
}

// RunWithFD runs one command with --porcelain, delivering fdPayload to vscbox
// on inherited file descriptor 3 (prepended as `<fdFlag> 3` in argv) while
// keeping stdin free for confirmations or secret input. Only --vault-fd and
// --passphrase-fd are accepted; an empty fdFlag behaves identically to Run.
func (r Runner) RunWithFD(ctx context.Context, args []string, stdin []byte, fdFlag string, fdPayload []byte) (Result, error) {
	if err := validateFDFlag(fdFlag, fdPayload); err != nil {
		return Result{}, err
	}
	if fdFlag == "" {
		return r.Run(ctx, args, stdin)
	}

	raw := len(args) > 2 && args[0] == "file" && args[2] == "get"
	full := make([]string, 0, len(args)+3)
	full = append(full, fdFlag, "3")
	full = append(full, args...)
	full = append(full, "--porcelain")

	pr, pw, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}

	cmd := r.Command(ctx, full, stdin)
	cmd.ExtraFiles = []*os.File{pr}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard // porcelain mode writes nothing there but a crash of vscbox itself

	buf := append([]byte(nil), fdPayload...)
	if err := cmd.Start(); err != nil {
		clear(buf)
		pr.Close()
		pw.Close()
		return Result{}, err
	}
	// Close the read end in the parent immediately so an early-exiting child
	// breaks the pipe and unblocks the writer goroutine with EPIPE.
	pr.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer pw.Close()
		defer clear(buf)
		_, _ = pw.Write(buf)
	}()

	runErr := cmd.Wait()
	wg.Wait()

	res, perr := Parse(&out, raw)
	if perr != nil {
		return res, perr
	}
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return res, runErr
	}
	return res, nil
}

// Parse reads porcelain output: the header, records, and the final result.
// With raw, a `file` record's last field is a byte count, and exactly that
// many bytes of content follow it.
func Parse(in io.Reader, raw bool) (Result, error) {
	var res Result
	br := bufio.NewReader(in)
	head, err := br.ReadString('\n')
	if err != nil && head == "" {
		return res, errors.New("vscbox printed nothing")
	}
	h := strings.Split(strings.TrimRight(head, "\n"), "\t")
	if len(h) < 2 || h[0] != "porcelain" {
		return res, fmt.Errorf("vscbox did not print a porcelain header: %q", head)
	}
	if h[1] != Version {
		return res, fmt.Errorf("vscbox speaks porcelain version %s; this server was built for %s", h[1], Version)
	}
	sawResult := false
	for {
		line, err := br.ReadString('\n')
		if line == "" && err != nil {
			break
		}
		line = strings.TrimRight(line, "\n")
		f := strings.Split(line, "\t")
		if f[0] == "result" {
			sawResult = true
			if len(f) > 1 {
				res.Code, _ = strconv.Atoi(f[1])
			}
			if len(f) > 2 {
				res.Class = f[2]
			}
			if len(f) > 3 && f[3] != "-" {
				res.Reason = f[3]
			}
			continue
		}
		rec := Record{Kind: f[0], Fields: f[1:]}
		res.Records = append(res.Records, rec)
		if raw && rec.Kind == "file" && res.Content == nil && len(rec.Fields) >= 3 {
			n, err := strconv.Atoi(rec.Fields[2])
			if err != nil || n < 0 || n > 16<<20 {
				return res, fmt.Errorf("bad file length %q", rec.Fields[2])
			}
			res.Content = make([]byte, n)
			if _, err := io.ReadFull(br, res.Content); err != nil {
				return res, fmt.Errorf("file content cut short: %w", err)
			}
		}
		if err != nil {
			break
		}
	}
	if !sawResult {
		return res, errors.New("vscbox ended without a result record")
	}
	return res, nil
}

// Stdout runs one command without --porcelain and copies its stdout to w as
// it arrives: the one command whose output is data rather than records is
// `cp <name>:<path> -`, the tar the code download streams. Its reason, when it
// fails, is the message vscbox's out.Report wrote to stderr (NO_COLOR is set,
// so it is text).
func (r Runner) Stdout(ctx context.Context, args []string, w io.Writer) (code int, reason string, err error) {
	cmd := r.Command(ctx, args, nil)
	cmd.Stdout = w
	var errb bytes.Buffer
	cmd.Stderr = &limited{b: &errb, n: 64 << 10}
	runErr := cmd.Run()
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return -1, "", runErr
	}
	// out.Report prints "error: <message>", which may run over several lines.
	reason = strings.TrimSpace(errb.String())
	if i := strings.LastIndex(reason, "error: "); i >= 0 {
		reason = strings.TrimSpace(reason[i+len("error: "):])
	}
	if exitErr != nil {
		return exitErr.ExitCode(), reason, nil
	}
	return 0, reason, nil
}

// limited keeps the first n bytes written to it and drops the rest, so a
// command that writes without end to stderr cannot grow the server's memory.
type limited struct {
	b *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// Stream runs a command whose output never ends by itself (logs, egress),
// calling each for every record until the context ends or the command does.
func (r Runner) Stream(ctx context.Context, args []string, each func(Record) error) error {
	args = append(append([]string{}, args...), "--porcelain")
	cmd := r.Command(ctx, args, nil)
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var werr error
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if f[0] == "porcelain" {
			continue
		}
		if werr = each(Record{Kind: f[0], Fields: f[1:]}); werr != nil {
			break
		}
	}
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	_ = cmd.Wait()
	return werr
}
