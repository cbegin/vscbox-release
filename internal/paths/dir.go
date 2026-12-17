package paths

import (
	"errors"
	"os"
	"syscall"
)

// ErrSymlink is returned by OpenDirNoFollow, OpenSubdirNoFollow, and
// EnsureSubdirNoFollow when the target directory is a symbolic link or was
// replaced with one between Lstat and OpenRoot.
var ErrSymlink = errors.New("is a symlink")

// ErrDirChanged is returned when the target directory's (dev, ino) changed
// between Lstat and OpenRoot and the path is not a symbolic link.
var ErrDirChanged = errors.New("directory changed while opening")

// beforeOpenRoot is a test seam invoked between Lstat and OpenRoot so unit
// tests can deterministically swap a directory for a symlink in that window.
var beforeOpenRoot func(path string)

func trimTrailingSlashes(p string) string {
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	return p
}

// OpenDirNoFollow opens dir as an *os.Root without following a symlink at dir
// itself. Because os.OpenRoot follows symlinks on its argument, we Lstat dir
// first (with trailing slashes stripped so POSIX Lstat does not traverse a
// link), open the Root (pinning a directory file descriptor), and verify that
// the opened descriptor has the same (dev, ino) as the Lstat result. Any swap
// to a symlink in between changes the inode and is refused with ErrSymlink.
func OpenDirNoFollow(dir string) (*os.Root, error) {
	dir = trimTrailingSlashes(dir)
	lst, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !lst.IsDir() {
		return nil, syscall.ENOTDIR
	}
	if beforeOpenRoot != nil {
		beforeOpenRoot(dir)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	rst, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	if !os.SameFile(lst, rst) {
		r.Close()
		if l2, lerr := os.Lstat(dir); lerr == nil && l2.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		return nil, ErrDirChanged
	}
	return r, nil
}

// OpenSubdirNoFollow opens single-component name beneath parent without
// following a symlink at name. Because Root.OpenRoot follows relative symlinks
// that stay within parent, we Lstat name in parent first and verify the opened
// Root's "." matches by (dev, ino).
func OpenSubdirNoFollow(parent *os.Root, name string) (*os.Root, error) {
	lst, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !lst.IsDir() {
		return nil, syscall.ENOTDIR
	}
	if beforeOpenRoot != nil {
		beforeOpenRoot(name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	rst, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(lst, rst) {
		sub.Close()
		if l2, lerr := parent.Lstat(name); lerr == nil && l2.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		return nil, ErrDirChanged
	}
	return sub, nil
}

// EnsureSubdirNoFollow opens single-component name beneath parent, creating it
// with perm (relative to parent's dirfd) if it does not exist. If name exists
// as a symlink — or is replaced with one during creation — it returns
// ErrSymlink.
func EnsureSubdirNoFollow(parent *os.Root, name string, perm os.FileMode) (*os.Root, error) {
	lst, err := parent.Lstat(name)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if mkErr := parent.Mkdir(name, perm); mkErr != nil && !os.IsExist(mkErr) {
			return nil, mkErr
		}
		lst, err = parent.Lstat(name)
		if err != nil {
			return nil, err
		}
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !lst.IsDir() {
		return nil, syscall.ENOTDIR
	}
	if beforeOpenRoot != nil {
		beforeOpenRoot(name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	rst, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(lst, rst) {
		sub.Close()
		if l2, lerr := parent.Lstat(name); lerr == nil && l2.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		return nil, ErrDirChanged
	}
	return sub, nil
}
