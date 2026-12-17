// Package paths compares paths by inode, never by string. A string
// comparison cannot see a firmlink (/System/Volumes/Data/Users is /Users) or
// a symlink alias of the home directory, and those are exactly the spellings
// a refusal has to catch. A path is resolved to its physical directory,
// every symlink followed.
package paths

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
)

// id is the device and inode a path leads to, symlinks followed.
func id(p string) (dev uint64, ino uint64, ok bool) {
	st, err := os.Stat(p)
	if err != nil {
		return 0, 0, false
	}
	s, isSys := st.Sys().(*syscall.Stat_t)
	if !isSys {
		return 0, 0, false
	}
	return uint64(s.Dev), s.Ino, true
}

// Same says whether two paths are the same: the same string, or resolving
// to the same inode. Comparing inodes rather than strings is what
// catches /System/Volumes/Data/Users/you and other aliases of your home that
// a textual prefix check would wave through. Symlinks are followed, so /etc
// and /private/etc compare equal.
func Same(a, b string) bool {
	if a == b {
		return true
	}
	da, ia, ok := id(a)
	if !ok {
		return false
	}
	db, ib, ok := id(b)
	if !ok {
		return false
	}
	return da == db && ia == ib
}

// physical resolves directory d with every symlink resolved, relative paths
// taken from the working directory. Logical `..` is taken off the path as
// text first, and the path as given is tried only if that fails.
func physical(d string) (string, error) {
	if d == "" {
		d = "."
	}
	if !filepath.IsAbs(d) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		d = wd + "/" + d
	}
	var first error
	for _, c := range []string{filepath.Clean(d), d} {
		err := enterable(c)
		if err == nil {
			r, e := filepath.EvalSymlinks(c)
			if e == nil {
				return r, nil
			}
			err = e
		}
		if first == nil {
			first = err
		}
	}
	return "", first
}

// enterable is whether chdir(2) would succeed, and its error if not.
func enterable(d string) error {
	st, err := os.Stat(d)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return syscall.ENOTDIR
	}
	return syscall.Access(d, 1)
}

// cdDiag says that d could not be entered, and why.
func cdDiag(d string, err error) {
	out.DiagErr(&out.FileErr{Op: "enter", Path: d, Err: err})
}

// Cd is d's physical path. When d cannot be entered,
// that is said now, and the result is "" and a failed command's error
// (out.StatusErr: a failed operation, for the caller to judge).
func Cd(d string) (string, error) {
	r, err := physical(d)
	if err != nil {
		cdDiag(d, err)
		return "", out.StatusErr(1)
	}
	return r, nil
}

// CdQuiet is Cd for a caller that goes on whatever happens (the path is a
// part of a larger one): a failed cd is only its diagnostic and "".
func CdQuiet(d string) string {
	r, err := physical(d)
	if err != nil {
		cdDiag(d, err)
		return ""
	}
	return r
}

// Dirname is the path less its last component, "." for none, and "/" for
// the root: the answers macOS's dirname(1) gives, which
// TestBasenameDirnameMatchMacOS holds.
func Dirname(p string) string {
	if p == "" {
		return "."
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "."
	}
	p = strings.TrimRight(p[:i], "/")
	if p == "" {
		return "/"
	}
	return p
}

// Basename is the last component, trailing slashes ignored: the answers
// macOS's basename(1) gives, which TestBasenameDirnameMatchMacOS holds.
func Basename(p string) string {
	q := strings.TrimRight(p, "/")
	if q == "" {
		if p == "" {
			return ""
		}
		return "/"
	}
	return q[strings.LastIndexByte(q, '/')+1:]
}

// Resolve is the physical path of something that exists: a directory by
// Cd, anything else as its folder's physical path and its own name. A cd
// that fails is its diagnostic; for a directory the error is Cd's, and for
// anything else the path goes on as "/<name>" with no error.
func Resolve(p string) (string, error) {
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return Cd(p)
	}
	return CdQuiet(Dirname(p)) + "/" + Basename(p), nil
}

// resolveInCondition is Resolve for a yes-or-no question (Within): a
// directory that cannot be entered is its diagnostic and "", which Within
// answers no.
func resolveInCondition(p string) string {
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return CdQuiet(p)
	}
	dir := CdQuiet(Dirname(p))
	if dir == "" {
		return ""
	}
	return dir + "/" + Basename(p)
}

// exists is whether something is there, a symlink followed.
func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Within is true if p is ancestor or below it, compared by inode
// at every level so aliases and symlinks count. Fails closed if p cannot be
// resolved to an absolute path.
func Within(p, ancestor string) bool {
	if !exists(p) {
		return false
	}
	cur := resolveInCondition(p)
	if cur == "" || !strings.HasPrefix(cur, "/") {
		return false
	}
	for {
		if Same(cur, ancestor) {
			return true
		}
		if cur == "/" {
			return false
		}
		parent := Dirname(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// Home is the physical path of the $HOME given. A home that cannot be
// entered is cd's diagnostic, "", and Cd's error.
func Home(home string) (string, error) {
	return Cd(home)
}

// CredentialStores is the folders of your Mac that hold
// credentials or private state, refused as mount sources, copy sources and
// key locations along with everything inside them.
//
// A HOME that cannot be entered ends nothing here: it is cd's diagnostic,
// and the list is made from "". home is $HOME.
func CredentialStores(home string) []string {
	h := CdQuiet(home)
	return []string{h + "/Library", h + "/.ssh", h + "/.aws", h + "/.config", h + "/.gnupg", h + "/.docker", h + "/.kube"}
}
