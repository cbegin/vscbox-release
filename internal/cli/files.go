package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/fsafe"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
)

// The file reads and writes the commands share. Each says its own failure,
// once, in the one form ("vscbox: could not <verb> <path>: <reason>",
// out.FileErr), at the point it fails, and gives the caller an error
// (out.StatusErr: a failed operation, said) to decide whether the command
// goes on; a caller ends with it only through exitOf, which drops its
// Status. The statuses are the contract scripts see; the words are
// vscbox's.

// sayFileErr says a failed file operation.
func sayFileErr(op, path string, err error) {
	out.DiagErr(&out.FileErr{Op: op, Path: path, Err: err})
}

// readText is f's bytes, and status 1 when it cannot be read, said. What
// was read is returned even then: for a file that cannot be opened, and for
// a folder, that is nothing.
func readText(f string) (string, error) {
	data, err := os.ReadFile(f)
	if err != nil {
		sayFileErr("read", f, err)
		return string(data), out.StatusErr(1)
	}
	return string(data), nil
}

// readTemplate is readText for a file vscbox ships, where a folder in its
// place reads as empty and is not a failure: the template is then simply
// absent, and the caller decides what that means.
func readTemplate(f string) (string, error) {
	data, err := os.ReadFile(f)
	if err != nil {
		if errors.Is(err, syscall.EISDIR) {
			return "", nil
		}
		sayFileErr("read", f, err)
		return "", out.StatusErr(1)
	}
	return string(data), nil
}

// prefixedLines is, for each line of the file f that starts with prefix,
// rep and the rest of the line after the prefix and its spaces, trailing
// newlines dropped (tool.Trimmed). A file that cannot be read is said
// (readTemplate) and gives nothing.
func prefixedLines(prefix, rep, f string) string {
	t, _ := readTemplate(f)
	var b strings.Builder
	for _, l := range ascii.Lines(t) {
		if strings.HasPrefix(l, prefix) {
			b.WriteString(rep + strings.TrimLeft(l[len(prefix):], " ") + "\n")
		}
	}
	// A file's text: NULs and the final newline are not part of the value.
	return tool.Trimmed(b.String())
}

// firstLineOf is the file's first line, NUL bytes dropped (tool.Trimmed), or
// "" when it cannot be read, said. (firstLine, of a string, is runtime.go's.)
func firstLineOf(f string) string {
	data, err := os.ReadFile(f)
	if err != nil {
		sayFileErr("read", f, err)
		return ""
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		data = data[:i]
	}
	// A file's text: NULs and the final newline are not part of the value.
	return tool.Trimmed(string(data))
}

// readFileLines is f's lines. A folder in f's place is nil, and nothing is
// said; any other failure is said, and is nil.
func readFileLines(f string) []string {
	data, err := os.ReadFile(f)
	if err != nil {
		if !errors.Is(err, syscall.EISDIR) {
			sayFileErr("read", f, err)
		}
		return nil
	}
	return ascii.Lines(string(data))
}

// linesWithout is every line of f for which drop is false, each ending in a
// newline, for a file with no NUL in it (the callers refuse one first). A
// file that cannot be read is said and gives no lines.
func linesWithout(f string, drop func(line string) bool) string {
	data, err := os.ReadFile(f)
	if err != nil {
		sayFileErr("read", f, err)
		return ""
	}
	var b strings.Builder
	for _, l := range ascii.Lines(string(data)) {
		if !drop(l) {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// copyFileTo copies f's bytes to w; status 1 when it cannot, said. The
// message names the side that failed: f for a read, w for a write.
func copyFileTo(f string, w *os.File) error {
	fh, err := os.Open(f)
	if err != nil {
		sayFileErr("read", f, err)
		return out.StatusErr(1)
	}
	defer fh.Close()
	src := &readErrOf{r: fh}
	if _, err := io.Copy(w, src); err != nil {
		if src.err != nil {
			sayFileErr("read", f, src.err)
		} else {
			sayFileErr("write", w.Name(), err)
		}
		return out.StatusErr(1)
	}
	return nil
}

// readErrOf is r with the last error its reads met (io.EOF aside) kept, so
// a copy that failed can tell whether reading or writing did.
type readErrOf struct {
	r   io.Reader
	err error
}

func (x *readErrOf) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err != nil && err != io.EOF {
		x.err = err
	}
	return n, err
}

// copyFile copies one file's bytes into dst. A dst that is not there is
// made with src's mode less the umask, so a template's mode carries over
// without loosening anything the umask holds back; one that is there is
// truncated and keeps its mode. A folder as src is refused. Status 1 on
// any failure, said.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		sayFileErr("read", src, err)
		return out.StatusErr(1)
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		sayFileErr("read", src, err)
		return out.StatusErr(1)
	}
	if st.IsDir() {
		sayFileErr("copy", src, syscall.EISDIR)
		return out.StatusErr(1)
	}
	o, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, st.Mode().Perm())
	if err != nil {
		sayFileErr("write", dst, err)
		return out.StatusErr(1)
	}
	_, err = io.Copy(o, in)
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		sayFileErr("write", dst, err)
		return out.StatusErr(1)
	}
	return nil
}

// allReadable is whether each path is there and each that is (or links to)
// a folder can be listed. Silent: the caller only asks.
func allReadable(ps []string) bool {
	for _, p := range ps {
		if _, err := os.Lstat(p); err != nil {
			return false
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			f, err := os.Open(p)
			if err != nil {
				return false
			}
			_, err = f.Readdirnames(-1)
			f.Close()
			if err != nil {
				return false
			}
		}
	}
	return true
}

// removeFiles removes each file (fsafe.RemoveFile: missing is fine, a
// folder is refused), every one tried; status 1 if any failed, each said.
func removeFiles(ps ...string) error {
	var res error
	for _, p := range ps {
		if err := fsafe.RemoveFile(p); err != nil {
			out.DiagErr(err)
			res = out.StatusErr(1)
		}
	}
	return res
}

// remove is removeFiles with its failure as the end of the command
// (exitOf).
func (a *app) remove(ps ...string) error {
	return exitOf(removeFiles(ps...))
}

// removeTrees removes each tree (fsafe.RemoveTree: no link followed), every
// one tried; status 1 if anything was left, each failure said.
func removeTrees(ps ...string) error {
	var res error
	for _, p := range ps {
		if err := fsafe.RemoveTree(p); err != nil {
			out.DiagErr(err)
			res = out.StatusErr(1)
		}
	}
	return res
}

// makeDirs makes d and the folders above it under umask um
// (fsafe.MkdirAll), saying which one failed, and the failure as status 1
// (exitOf).
func (a *app) makeDirs(d string, um int) error {
	if err := fsafe.MkdirAll(d, um); err != nil {
		out.DiagErr(err)
		return exitOf(out.StatusErr(1))
	}
	return nil
}

// makePrivateDir makes the folder d under umask 077, so it is the owner's
// alone from the moment it exists; with all, the folders above it too
// (fsafe.MkdirAll). Status 1 on failure, said unless quiet (a caller that
// says its own, clearer, message).
func makePrivateDir(d string, all, quiet bool) error {
	var err error
	if all {
		err = fsafe.MkdirAll(d, 077)
	} else {
		err = fsafe.Mkdir(d, 077)
	}
	if err != nil {
		if !quiet {
			out.DiagErr(err)
		}
		return out.StatusErr(1)
	}
	return nil
}

// makePrivateDirs is makePrivateDir of d and the folders above it, with its
// failure as the end of the command (exitOf).
func (a *app) makePrivateDirs(d string) error {
	return exitOf(makePrivateDir(d, true, false))
}

// rename renames src over dst, saying so when it cannot, and the failure as
// status 1 (exitOf). A folder at dst is a failure: every caller has
// refused a dst that is not a regular file before it wrote src, so only a
// race puts one there.
func (a *app) rename(src, dst string) error {
	if err := renameFile(src, dst); err != nil {
		sayFileErr("rename "+src+" to", dst, err)
		return exitOf(out.StatusErr(1))
	}
	return nil
}

// renameFile is the rename a.rename makes, exposed as a variable so tests can
// intercept or fail atomic renames directly.
var renameFile = os.Rename

// setMode sets p's mode (following a link), saying so when it cannot, and
// the failure as status 1 (exitOf).
func (a *app) setMode(p string, m os.FileMode) error {
	if err := os.Chmod(p, m); err != nil {
		sayFileErr("set the mode of", p, err)
		return exitOf(out.StatusErr(1))
	}
	return nil
}
