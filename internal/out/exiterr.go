package out

import (
	"errors"
	"fmt"
	"io"
)

// ExitError is how a command ends, as a value: a function that cannot go on
// returns one, and its callers pass it up (`if err != nil { return err }`)
// to the command, whose exit code is Code.
//
// The class is the code's (Class); Reason is the message, which porcelain
// mode reports in the result record rather than printing. A message is said
// where the failure happens, not where the error is finally handled, so that
// it comes out in its place among the command's other output (a warning
// said after the failure must not come before it): the helpers below say it
// at once and return the error Printed. An error made with NewErr is said by
// the first Report.
type ExitError struct {
	Code    int
	Reason  string
	Printed bool
	// Status marks a command that failed, rather than one that chose to
	// end: a program's status, a read that could not open its file, a cd
	// that could not enter its directory. Its diagnostic is printed
	// already. It is how compose failing is told from vscbox refusing to
	// run it, and how a bindings file that cannot be read is told from one
	// that is refused (IsStatus); a helper's failure loses it (Printed, its
	// code and reason kept) before it ends a command.
	Status bool
}

func (e *ExitError) Error() string {
	if e.Reason != "" {
		return e.Reason
	}
	return fmt.Sprintf("exit %d", e.Code)
}

// Class is the exit class the code reports.
func (e *ExitError) Class() string { return CodeClass(e.Code) }

// AsExit is err as an ExitError: itself, or for any other error a failure
// (code 1) with its text as the reason, not yet said. nil for nil.
func AsExit(err error) *ExitError {
	if err == nil {
		return nil
	}
	var e *ExitError
	if errors.As(err, &e) {
		return e
	}
	return &ExitError{Code: 1, Reason: err.Error()}
}

// NewErr is the error that ends a command with class's code and msg as its
// reason, not yet said.
func NewErr(class, msg string) *ExitError {
	return &ExitError{Code: ClassCode(class), Reason: msg}
}

// Report says an error's message once: nothing more if it was said
// already. In porcelain mode the message is not printed: it becomes
// the reason in the final result record. A cancellation is not an error, and
// is said on stdout. It returns err, for `return out.Report(err)`.
func Report(err error) error {
	e := AsExit(err)
	if e == nil || e.Printed {
		return err
	}
	e.Printed = true
	switch {
	case Porcelain:
		// Not printed: the result record carries it, from the error.
	case e.Class() == Cancelled:
		io.WriteString(Stdout, e.Reason+"\n")
	default:
		io.WriteString(Stderr, CRed+"error:"+CReset+" "+e.Reason+"\n")
	}
	if e != err {
		return e
	}
	return err
}

// FailAs is msg said now, and the error that ends the command with class's
// exit code.
func FailAs(class, msg string) error { return Report(NewErr(class, msg)) }

// The classes' own helpers, each FailAs: the message said now.
func FailErr(msg string) error      { return FailAs(Failed, msg) }
func UsageErr(msg string) error     { return FailAs(Usage, msg) }
func RefusedErr(msg string) error   { return FailAs(Refused, msg) }
func BusyErr(msg string) error      { return FailAs(Busy, msg) }
func ConflictErr(msg string) error  { return FailAs(Conflict, msg) }
func NotFoundErr(msg string) error  { return FailAs(NotFound, msg) }
func CancelledErr(msg string) error { return FailAs(Cancelled, msg) }
func LockedErr(msg string) error    { return FailAs(Locked, msg) }

// CodeErr is the end of the command with that code and nothing said.
func CodeErr(code int) error { return &ExitError{Code: code, Printed: true} }

// StatusErr is a command that failed with code, its diagnostic printed
// already (ExitError.Status).
func StatusErr(code int) error { return &ExitError{Code: code, Printed: true, Status: true} }

// StatusOf is a program's exit status as an error: nil for 0, otherwise a
// failed command (StatusErr) with that code. It is the one place a status
// becomes an error, so 127, 126 and 128+n pass through as they came.
func StatusOf(code int) error {
	if code == 0 {
		return nil
	}
	return StatusErr(code)
}

// IsStatus says whether err is a failed command rather than an exit.
func IsStatus(err error) bool {
	e := AsExit(err)
	return e != nil && e.Status
}
