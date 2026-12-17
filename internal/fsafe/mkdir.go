package fsafe

import (
	"errors"
	"os"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
)

// Mkdir makes one folder at path under umask um, so its mode is 0777 less
// the umask from the moment it exists: a folder meant to be private is
// never briefly readable, as it would be made at the default and chmod'ed
// after. The error names path.
func Mkdir(path string, um int) error {
	old := syscall.Umask(um)
	err := syscall.Mkdir(path, 0o777)
	syscall.Umask(old)
	if err != nil {
		return &out.FileErr{Op: "make", Path: path, Err: err}
	}
	return nil
}

// MkdirAll makes path and every folder above it that is not there, each
// component in turn from the first slash, under umask um. The last gets 0777
// less the umask; the ones above it keep the owner's write and search bits
// whatever the umask, so a strict umask cannot leave a folder vscbox made
// unable to hold the next one. A component that exists is fine if it is a
// folder (or a link to one); one that is not is "File exists" when it is the
// last and "Not a directory" when it is above. The error names the failing
// component, as far as the path goes there, and nothing below it is made.
func MkdirAll(path string, um int) error {
	old := syscall.Umask(um)
	defer syscall.Umask(old)
	numask := um &^ 0o300
	p := []byte(path)
	i := 0
	if len(p) > 0 && p[0] == '/' {
		i = 1
	}
	first, last := true, false
	for ; !last; i++ {
		if i >= len(p) {
			last = true
		} else if p[i] != '/' {
			continue
		}
		prefix := string(p[:i])
		if !last && i+1 >= len(p) {
			last = true
		}
		if first {
			syscall.Umask(numask)
			first = false
		}
		if last {
			syscall.Umask(um)
		}
		err := syscall.Mkdir(prefix, 0o777)
		if err == nil {
			continue
		}
		fail := func(err error) error { return &out.FileErr{Op: "make", Path: prefix, Err: err} }
		if err != syscall.EEXIST && err != syscall.EISDIR {
			return fail(err)
		}
		st, serr := os.Stat(prefix)
		if serr != nil {
			var en syscall.Errno
			if errors.As(serr, &en) {
				return fail(en)
			}
			return fail(serr)
		}
		if !st.IsDir() {
			if last {
				return fail(syscall.EEXIST)
			}
			return fail(syscall.ENOTDIR)
		}
	}
	return nil
}
