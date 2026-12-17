package out

// FileErr is a file operation that failed, in the one form vscbox says every
// such failure: "could not <Op> <Path>: <reason>". One form, so a message
// names what vscbox tried and on which path in its own words, and the reason
// is always ErrText's.
//
// Op is the verb, with anything that comes between it and the path:
// "read", "remove", "rename /a/x.tmp to". Err is the errno or, for a refusal
// that is not one, a short clause ("the path is empty").
type FileErr struct {
	Op, Path string
	Err      error
}

func (e *FileErr) Error() string {
	p := e.Path
	if p == "" {
		// Said as "", so the message does not read as a verb with no object.
		p = `""`
	}
	return "could not " + e.Op + " " + p + ": " + ErrText(e.Err)
}

func (e *FileErr) Unwrap() error { return e.Err }

// DiagErr says err with Diag, each error that errors.Join put together on a
// line of its own, so a walk that failed at several paths names each one as
// a single failure would be named. A nil error says nothing.
func DiagErr(err error) {
	if err == nil {
		return
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			DiagErr(e)
		}
		return
	}
	Diag(err.Error())
}
