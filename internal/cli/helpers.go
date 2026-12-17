package cli

import (
	"bytes"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
)

// Small text and file helpers shared by the commands, in Go: vscbox runs only
// the external systems it drives as programs; internal/fsafe has the file
// operations whose semantics matter for safety, internal/ascii the text
// handling.

// currentUmask is the process's umask, read without changing it.
func currentUmask() int {
	old := syscall.Umask(0)
	syscall.Umask(old)
	return old
}

// outputUnset is a program run without the variables in unset, stderr
// discarded: what it printed (tool.Trimmed) and its status as an error.
func (a *app) outputUnset(unset []string, name string, args ...string) (string, error) {
	var b bytes.Buffer
	code := tool.Cmd{Env: tool.Without(a.environ(), unset...), Name: name, Args: args, Stdout: &b, Stderr: tool.Devnull()}.Run()
	// A program's output: its trailing newline is not part of the value.
	return tool.Trimmed(b.String()), out.StatusOf(code)
}

// entries is dir's non-dot entries whose names end in suffix (every
// non-dot entry for ""), as dir/name, sorted; nil when dir cannot be read or
// nothing matches.
func entries(dir, suffix string) []string {
	var res []string
	if f, err := os.Open(dir); err == nil {
		names, _ := f.Readdirnames(-1)
		f.Close()
		for _, n := range names {
			if !strings.HasPrefix(n, ".") && strings.HasSuffix(n, suffix) {
				res = append(res, dir+"/"+n)
			}
		}
	}
	sort.Strings(res)
	return res
}

// indentLines is each line of text with pad
// before it, a last line without a newline kept without one, nothing for no
// text.
func indentLines(text, pad string) string {
	if text == "" {
		return ""
	}
	nl := strings.HasSuffix(text, "\n")
	ls := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var b strings.Builder
	for i, l := range ls {
		b.WriteString(pad + l)
		if i < len(ls)-1 || nl {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// fieldAt returns f[i] when in range, or "" otherwise.
func fieldAt(f []string, i int) string {
	if i >= 0 && i < len(f) {
		return f[i]
	}
	return ""
}

// colimaRows parses `colima list` output, returning whitespace-split fields
// for each row after the header line.
func colimaRows(list string) [][]string {
	var rows [][]string
	for i, line := range ascii.Lines(list) {
		if i > 0 {
			rows = append(rows, strings.Fields(line))
		}
	}
	return rows
}

// uniqueOf is each distinct string of ss, in order of first appearance.
func uniqueOf(ss []string) []string {
	seen := map[string]bool{}
	var u []string
	for _, x := range ss {
		if !seen[x] {
			seen[x] = true
			u = append(u, x)
		}
	}
	return u
}

// bindingLineOf is whether a secrets.bindings line binds key: the KEY first,
// after any white space, and white space after it.
func bindingLineOf(key string) func(string) bool {
	return func(l string) bool {
		i := 0
		for i < len(l) && ascii.IsSpace(l[i]) {
			i++
		}
		return strings.HasPrefix(l[i:], key) && len(l) > i+len(key) && ascii.IsSpace(l[i+len(key)])
	}
}

// feed is vscbox's own Go (left) writing into a program's stdin: b
// started with the read end of a pipe as its stdin, left given the write
// end, which is closed when left returns, so b sees the end of its input.
// The error is left's if it failed, else b's status (out.StatusOf); b is
// waited for either way. A left side whose reader has gone gets a write
// error and returns, as a program would end by SIGPIPE.
func feed(left func(w io.Writer) error, b tool.Cmd) error {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	b.Stdin = r
	wait := b.Start()
	r.Close()
	lerr := left(w)
	w.Close()
	berr := out.StatusOf(wait())
	if lerr != nil {
		return lerr
	}
	return berr
}

// listening is whether something accepts a TCP connection on this Mac's
// loopback at port. A port that is not one is no connection.
func listening(port string) bool {
	c, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// confClaims is whether one of the files, read as lines, has line exactly as
// one of them. A file that cannot be read is passed over.
func confClaims(files []string, line string) bool {
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range ascii.Lines(string(data)) {
			if l == line {
				return true
			}
		}
	}
	return false
}
