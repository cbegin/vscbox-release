package out

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

// ErrText is an error as vscbox's diagnostics word it, the way the tools
// print theirs: strerror's text for its errno, capitalised ("No such file or
// directory", "Permission denied"). The path an *os.PathError or *os.LinkError
// carries is left out, because every caller names the file itself. An error
// with no errno is its innermost text, as written: Go's own words are not
// strerror's, and a test pins a read error's text unchanged.
//
// It replaces three helpers that agreed on every error with an errno and
// differed on the rest (conf.ErrText kept the operation and path, cli's
// errTextOf capitalised, and a third did neither, which is the rule kept).
func ErrText(err error) string {
	if err == nil {
		return ""
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		return capitalise(en.Error())
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return ErrText(pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) && le.Err != nil {
		return ErrText(le.Err)
	}
	return err.Error()
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
