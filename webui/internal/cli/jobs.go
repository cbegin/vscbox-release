package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Jobs: every mutation runs as a job that belongs to the server, not to a tab
// or a session. The request that starts one returns as
// soon as the process has started; everything after is observation. Closing a
// tab, signing out or a session expiring stops nothing. Stopping a job is its
// own action, and sends its process group SIGINT — what ctrl-C does.
//
// A job's record and output are written to disk as it runs (0600, the last 50
// kept), so the next `vscbox ui` can show what a crash or a kill interrupted.

// Line is one numbered record of a job's output.
type Line struct {
	N      int      `json:"n"`
	Kind   string   `json:"kind"`
	Fields []string `json:"fields"`
}

// JobInfo is what the page is told about a job.
type JobInfo struct {
	ID          string    `json:"id"`
	Workspace   string    `json:"workspace,omitempty"`
	VM          string    `json:"vm,omitempty"`
	Argv        []string  `json:"argv"`
	Started     time.Time `json:"started"`
	Ended       time.Time `json:"ended,omitempty"`
	Done        bool      `json:"done"`
	Exit        int       `json:"exit"`
	Class       string    `json:"class,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Interrupted bool      `json:"interrupted,omitempty"`
}

// Job is one running or finished command.
type Job struct {
	mu      sync.Mutex
	info    JobInfo
	lines   []Line
	changed chan struct{} // closed and replaced whenever something is added
	cmd     *exec.Cmd
	out     *os.File
	// stopping: the server interrupted it on its way out. What the command
	// then says of its own failure — "the image build failed" — is true of
	// the symptom and wrong about the cause, so the record says what happened.
	stopping bool
}

// Jobs owns every job this server started, and remembers the last 50.
type Jobs struct {
	Runner Runner
	Dir    string // ~/.vscbox/ui/jobs
	Keep   int
	mu     sync.Mutex
	jobs   map[string]*Job
	seq    int // bumped on every change, for the push channel
}

// ErrNoJob is an id this server does not know.
var ErrNoJob = errors.New("no such job")

// OpenJobs loads the jobs a previous run recorded. One with no end is shown
// as interrupted: the server stopped while it ran.
func OpenJobs(r Runner, dir string) (*Jobs, error) {
	js := &Jobs{Runner: r, Dir: dir, Keep: 50, jobs: map[string]*Job{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var info JobInfo
		if json.Unmarshal(b, &info) != nil || info.ID == "" || info.ID+".json" != e.Name() {
			continue
		}
		j := &Job{info: info, changed: make(chan struct{})}
		if !info.Done {
			j.info.Done, j.info.Interrupted, j.info.Class = true, true, "interrupted"
			j.info.Reason = "the server stopped while this ran; run it again"
		}
		out := filepath.Join(dir, info.ID+".out")
		j.lines = readLines(out)
		if maskLines(j.lines) {
			writeLines(out, j.lines)
		}
		js.jobs[info.ID] = j
	}
	return js, nil
}

func readLines(p string) []Line {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Line
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var l Line
		if json.Unmarshal(sc.Bytes(), &l) == nil {
			out = append(out, l)
		}
	}
	return out
}

// A box's password as older `vscbox up` versions printed it:
// "password  <32 letters and digits>". maskLines replaces each occurrence
// with a fixed run of stars, on every line a job writes and on every saved
// job once at start, so job logs on disk never retain raw passwords while
// still reading as a password line. Stars rather than nothing: an empty field
// looks like a cut-off log. Anchored to the line's start so the hint
// "password  vscbox password <name> --copy" never loses a 32-character
// workspace name.
var boxPassword = regexp.MustCompile(`^(\s*password\s+)[A-Za-z0-9]{32}\b`)

const passwordMask = "********"

func maskFields(f []string) bool {
	changed := false
	for i, v := range f {
		if m := boxPassword.ReplaceAllString(v, "${1}"+passwordMask); m != v {
			f[i], changed = m, true
		}
	}
	return changed
}

func maskLines(ls []Line) bool {
	changed := false
	for i := range ls {
		if maskFields(ls[i].Fields) {
			changed = true
		}
	}
	return changed
}

// writeLines replaces a saved job's output, through a new file and a rename
// so a crash leaves the old one or the new one, never half of either.
func writeLines(p string, ls []Line) {
	var b []byte
	for _, l := range ls {
		if x, err := json.Marshal(l); err == nil {
			b = append(append(b, x...), '\n')
		}
	}
	tmp := p + ".new"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, p)
	}
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

// Start runs vscbox with args as a workspace job. The process is not tied to
// any request: its context is the server's own, so a request that ends — a
// dropped stream, a closed tab — cannot end it.
func (js *Jobs) Start(workspace string, args []string, stdin []byte) (JobInfo, error) {
	return js.start(workspace, "", args, stdin, "", nil)
}

// StartWithFD runs vscbox with args as a workspace job and delivers fdPayload
// on inherited file descriptor 3 (`<fdFlag> 3`), keeping stdin free for
// confirmations. JobInfo.Argv records only `vscbox` and args — never the
// internal FD flag or the payload.
func (js *Jobs) StartWithFD(workspace string, args []string, stdin []byte, fdFlag string, fdPayload []byte) (JobInfo, error) {
	return js.start(workspace, "", args, stdin, fdFlag, fdPayload)
}

// StartVM runs vscbox with args as a VM job (leaving Workspace empty and
// setting VM so the console links the job to the VM screen).
func (js *Jobs) StartVM(vm string, args []string, stdin []byte) (JobInfo, error) {
	return js.start("", vm, args, stdin, "", nil)
}

// StartVMWithFD runs vscbox with args as a VM job and delivers fdPayload on
// inherited file descriptor 3 (`<fdFlag> 3`).
func (js *Jobs) StartVMWithFD(vm string, args []string, stdin []byte, fdFlag string, fdPayload []byte) (JobInfo, error) {
	return js.start("", vm, args, stdin, fdFlag, fdPayload)
}

func (js *Jobs) start(workspace, vm string, args []string, stdin []byte, fdFlag string, fdPayload []byte) (JobInfo, error) {
	if err := validateFDFlag(fdFlag, fdPayload); err != nil {
		return JobInfo{}, err
	}
	id := newID()
	j := &Job{changed: make(chan struct{}), info: JobInfo{ID: id, Workspace: workspace, VM: vm, Argv: append([]string{"vscbox"}, args...), Started: time.Now().UTC()}}

	var full []string
	if fdFlag != "" {
		full = make([]string, 0, len(args)+3)
		full = append(full, fdFlag, "3")
		full = append(full, args...)
		full = append(full, "--porcelain")
	} else {
		full = append(append([]string{}, args...), "--porcelain")
	}

	cmd := js.Runner.Command(context.Background(), full, stdin)
	cmd.Stderr = io.Discard

	var pr, pw *os.File
	var buf []byte
	if fdFlag != "" {
		var err error
		pr, pw, err = os.Pipe()
		if err != nil {
			return JobInfo{}, err
		}
		cmd.ExtraFiles = []*os.File{pr}
		buf = append([]byte(nil), fdPayload...)
	}
	cleanupFD := func() {
		if buf != nil {
			clear(buf)
		}
		if pr != nil {
			pr.Close()
		}
		if pw != nil {
			pw.Close()
		}
	}

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		cleanupFD()
		return JobInfo{}, err
	}
	out, err := os.OpenFile(filepath.Join(js.Dir, id+".out"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		cleanupFD()
		return JobInfo{}, err
	}
	j.out, j.cmd = out, cmd
	if err := cmd.Start(); err != nil {
		cleanupFD()
		out.Close()
		os.Remove(out.Name())
		return JobInfo{}, err
	}

	var fdDone chan struct{}
	if fdFlag != "" {
		// Close the read end in the parent immediately so an early-exiting
		// child breaks the pipe and unblocks the writer goroutine.
		pr.Close()
		fdDone = make(chan struct{})
		go func() {
			defer close(fdDone)
			defer pw.Close()
			defer clear(buf)
			_, _ = pw.Write(buf)
		}()
	}

	js.mu.Lock()
	js.jobs[id] = j
	js.seq++
	js.mu.Unlock()
	js.persist(j)
	go js.follow(j, pipe, fdDone)
	js.prune()
	return j.Info(), nil
}

func (js *Jobs) follow(j *Job, pipe io.Reader, fdDone <-chan struct{}) {
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		switch f[0] {
		case "porcelain":
			continue
		case "result":
			j.mu.Lock()
			if len(f) > 2 {
				j.info.Class = f[2]
			}
			if len(f) > 3 && f[3] != "-" {
				j.info.Reason = f[3]
			}
			j.mu.Unlock()
			continue
		}
		j.add(f[0], f[1:])
	}
	err := j.cmd.Wait()
	if fdDone != nil {
		<-fdDone
	}
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
		if code < 0 { // killed by a signal
			code = 130
		}
	} else if err != nil {
		code = 1
	}
	j.mu.Lock()
	j.info.Done, j.info.Exit, j.info.Ended = true, code, time.Now().UTC()
	if j.stopping && code != 0 {
		j.info.Interrupted, j.info.Class = true, "interrupted"
		j.info.Reason = "the console was stopped while this ran; every vscbox command is safe to run again"
	}
	if j.info.Class == "" {
		if code == 0 {
			j.info.Class = "done"
		} else {
			j.info.Class = "failed"
		}
	}
	j.out.Close()
	j.notify()
	j.mu.Unlock()
	js.persist(j)
	js.mu.Lock()
	js.seq++
	js.mu.Unlock()
}

func (j *Job) add(kind string, fields []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	maskFields(fields)
	l := Line{N: len(j.lines) + 1, Kind: kind, Fields: fields}
	j.lines = append(j.lines, l)
	if b, err := json.Marshal(l); err == nil && j.out != nil {
		j.out.Write(append(b, '\n'))
	}
	j.notify()
}

// notify wakes every reader waiting on this job; the caller holds j.mu.
func (j *Job) notify() {
	close(j.changed)
	j.changed = make(chan struct{})
}

// Info is a snapshot.
func (j *Job) Info() JobInfo {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.info
}

func (js *Jobs) persist(j *Job) {
	b, _ := json.Marshal(j.Info())
	p := filepath.Join(js.Dir, j.Info().ID+".json")
	tmp := p + ".new"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, p)
	}
}

// prune keeps the last Keep jobs on disk and in memory, never a running one.
func (js *Jobs) prune() {
	js.mu.Lock()
	defer js.mu.Unlock()
	ids := make([]string, 0, len(js.jobs))
	for id := range js.jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids) // ids start with the time, so this is oldest first
	for len(ids) > js.Keep {
		id := ids[0]
		ids = ids[1:]
		if !js.jobs[id].Info().Done {
			continue
		}
		delete(js.jobs, id)
		os.Remove(filepath.Join(js.Dir, id+".json"))
		os.Remove(filepath.Join(js.Dir, id+".out"))
	}
}

// List returns every job, newest first.
func (js *Jobs) List() []JobInfo {
	js.mu.Lock()
	all := make([]*Job, 0, len(js.jobs))
	for _, j := range js.jobs {
		all = append(all, j)
	}
	js.mu.Unlock()
	out := make([]JobInfo, 0, len(all))
	for _, j := range all {
		out = append(out, j.Info())
	}
	sort.Slice(out, func(a, b int) bool {
		if !out[a].Started.Equal(out[b].Started) {
			return out[a].Started.After(out[b].Started)
		}
		return out[a].ID > out[b].ID
	})
	return out
}

// Seq changes whenever any job does; the push channel compares it.
func (js *Jobs) Seq() int {
	js.mu.Lock()
	defer js.mu.Unlock()
	s := js.seq
	for _, j := range js.jobs {
		j.mu.Lock()
		s += len(j.lines)
		j.mu.Unlock()
	}
	return s
}

func (js *Jobs) get(id string) (*Job, error) {
	js.mu.Lock()
	defer js.mu.Unlock()
	j, ok := js.jobs[id]
	if !ok {
		return nil, ErrNoJob
	}
	return j, nil
}

// Get is one job's current state.
func (js *Jobs) Get(id string) (JobInfo, error) {
	j, err := js.get(id)
	if err != nil {
		return JobInfo{}, err
	}
	return j.Info(), nil
}

// Follow calls each for every line after `from`, as they arrive, until the job
// ends or ctx does. Ending ctx — a reader going away — touches nothing but
// this reader.
func (js *Jobs) Follow(ctx context.Context, id string, from int, each func(Line) error) (JobInfo, error) {
	j, err := js.get(id)
	if err != nil {
		return JobInfo{}, err
	}
	next := from
	for {
		j.mu.Lock()
		var batch []Line
		if next < len(j.lines) {
			batch = append(batch, j.lines[next:]...)
		}
		done, wait, info := j.info.Done, j.changed, j.info
		j.mu.Unlock()
		for _, l := range batch {
			if err := each(l); err != nil {
				return info, err
			}
			next = l.N
		}
		if done && len(batch) == 0 {
			return info, nil
		}
		if len(batch) > 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return info, ctx.Err()
		case <-wait:
		}
	}
}

// Stop sends the job's process group SIGINT, as ctrl-C would.
func (js *Jobs) Stop(id string) error {
	j, err := js.get(id)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.info.Done || j.cmd == nil || j.cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-j.cmd.Process.Pid, syscall.SIGINT)
}

// Shutdown: SIGINT to every running job, up to `wait` for them to end, then
// SIGKILL to what is left. The CLI's own EXIT trap releases each lock, or the
// next command reclaims it as stale.
func (js *Jobs) Shutdown(wait time.Duration) {
	var running []*Job
	js.mu.Lock()
	for _, j := range js.jobs {
		if !j.Info().Done && j.cmd != nil && j.cmd.Process != nil {
			running = append(running, j)
		}
	}
	js.mu.Unlock()
	for _, j := range running {
		j.mu.Lock()
		j.stopping = true
		j.mu.Unlock()
		syscall.Kill(-j.cmd.Process.Pid, syscall.SIGINT)
	}
	deadline := time.Now().Add(wait)
	for _, j := range running {
		for !j.Info().Done && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if !j.Info().Done {
			syscall.Kill(-j.cmd.Process.Pid, syscall.SIGKILL)
		}
	}
}

// Atoi is strconv.Atoi with a default, for ?from=.
func Atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return n
	}
	return def
}
