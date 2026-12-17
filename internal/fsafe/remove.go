// Package fsafe is the file operations whose exact semantics vscbox relies on
// for safety or for file modes, where the standard library's would do
// something else:
//
//   - removal never follows a symlink, not even one swapped in for a folder
//     during the walk, so a link in a workspace cannot make vscbox delete
//     something outside it (os.RemoveAll is close, but stops at the first
//     error rather than naming each entry it could not remove and going on);
//   - a file removal refuses a folder, because a folder where vscbox keeps a
//     file is not vscbox's to delete;
//   - folders are made under a given umask, which decides their mode, so a
//     folder meant to be private is private from the moment it exists;
//   - an archive is written without following a symlink, without macOS's
//     AppleDouble `._` entries and extended attributes, and with each problem
//     named as it happens.
//
// Each returns an error that is an *out.FileErr, or several joined, worded
// "could not <verb> <path>: <reason>"; a caller says it with out.DiagErr.
package fsafe

import (
	"errors"
	"os"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

// RemoveFile removes the file, symlink or other non-folder at p. A path that
// is not there is fine. A folder is refused and left: a folder where vscbox
// keeps a file was put there by someone else, and is theirs. A symlink is
// unlinked, never followed.
func RemoveFile(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return &out.FileErr{Op: "remove", Path: p, Err: err}
	}
	if st.IsDir() {
		return &out.FileErr{Op: "remove", Path: p, Err: syscall.EISDIR}
	}
	if err := syscall.Unlink(p); err != nil {
		return &out.FileErr{Op: "remove", Path: p, Err: err}
	}
	return nil
}

// RemoveTree removes p and, for a folder, everything in it. A path that is
// not there is fine. A symlink is removed, never followed, anywhere in the
// tree. A folder is emptied in the order it lists its entries, then removed.
// Each entry that cannot be removed is named and the walk goes on, so the
// folders above it fail in turn ("Directory not empty"): as much is removed
// as can be, and every failure is in the error. A folder that cannot be read
// is named and left, even an empty one, since what it holds is unknown.
//
// "" and a path ending in . or .. are refused: the first names nothing, and
// the others name a folder by a route that is easy to get wrong.
func RemoveTree(p string) error {
	if p == "" {
		return &out.FileErr{Op: "remove", Path: p, Err: errors.New("the path is empty")}
	}
	if b := paths.Basename(p); b == "." || b == ".." {
		return &out.FileErr{Op: "remove", Path: p, Err: errors.New("a path ending in . or .. is never removed")}
	}
	var errs []error
	rmTree(p, &errs)
	return errors.Join(errs...)
}

// rmTree removes p as RemoveTree says, adding each failure to errs; false if
// anything was left.
func rmTree(p string, errs *[]error) bool {
	fail := func(err error) bool {
		*errs = append(*errs, &out.FileErr{Op: "remove", Path: p, Err: err})
		return false
	}
	st, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		return fail(err)
	}
	if !st.IsDir() {
		if err := syscall.Unlink(p); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fail(err)
		}
		return true
	}
	// A folder that cannot be read is named with the read's error and not
	// removed, empty or not. Opened without following a link, and held to
	// the folder Lstat saw, so a link swapped in for it is not walked.
	names, err := readDirNoFollow(p, st)
	if err != nil {
		return fail(err)
	}
	ok := true
	for _, n := range names {
		if !rmTree(p+"/"+n, errs) {
			ok = false
		}
	}
	if err := syscall.Rmdir(p); err != nil && !errors.Is(err, syscall.ENOENT) {
		return fail(err)
	}
	return ok
}

// sameFile is whether two stats name one file (device and inode).
func sameFile(a, b os.FileInfo) bool {
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && x.Dev == y.Dev && x.Ino == y.Ino
}

// openNoFollow opens p (a folder when dir is set) without following a
// symlink at it, and only if it is still the file st describes; anything
// else is ELOOP or the error opening gives. The check against st is what
// closes the gap between a caller's Lstat and its open.
func openNoFollow(p string, st os.FileInfo, dir bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	f, err := os.OpenFile(p, flags, 0)
	if err != nil {
		return nil, err
	}
	if fst, err := f.Stat(); err != nil || !sameFile(fst, st) {
		f.Close()
		return nil, syscall.ELOOP
	}
	return f, nil
}

// readDirNoFollow is the names in folder p, in the order it lists them,
// read through openNoFollow.
func readDirNoFollow(p string, st os.FileInfo) ([]string, error) {
	f, err := openNoFollow(p, st, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}
