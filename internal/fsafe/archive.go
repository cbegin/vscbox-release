package fsafe

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
)

// Archive writes a tar archive of dir/name to w: name and, for a folder,
// everything under it, with paths relative to dir. It is what `vscbox cp`
// sends into a box, so it is written to carry nothing the user did not put
// there: no symlink is followed (a link is archived as a link), there are no
// macOS AppleDouble `._` entries and no extended attributes, and owner names
// are left empty.
//
// The walk takes a folder's entries in the order the folder lists them, then
// the folders among them, the last found first (the order macOS's tar uses,
// which the tests compare with). A second name for a file already written is
// a hard link to it.
//
// Each problem is said through say as it happens, naming the full path. A
// folder that cannot be read is written, named, and the walk goes on; a file
// that cannot be opened ends the archive there, so the box never receives a
// tree with a file silently missing from the middle of it. A socket is
// skipped with a warning and is not a failure: tar cannot hold one. A writer
// that has gone (the reader ended) ends the archive silently, as a program
// ends by SIGPIPE.
//
// The error is non-nil exactly when the archive is incomplete: the
// failures already said, or the write error.
func Archive(w io.Writer, dir, name string, say func(string)) error {
	var errs []error
	fail := func(err error) {
		say(err.Error())
		errs = append(errs, err)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		if err == nil {
			err = syscall.ENOTDIR
		}
		fail(&out.FileErr{Op: "read", Path: dir, Err: err})
		return errors.Join(errs...)
	}
	tw := tar.NewWriter(w)
	// broken: the archive could not be written (its reader has gone).
	var broken error
	type id struct{ dev, ino uint64 }
	links := map[id]string{}
	// add writes one entry: whether to go on, and whether it was a folder.
	add := func(arch string) (bool, bool) {
		full := dir + "/" + arch
		fi, err := os.Lstat(full)
		if err != nil {
			fail(&out.FileErr{Op: "archive", Path: full, Err: err})
			return true, false
		}
		m := fi.Mode()
		if m&os.ModeSocket != 0 {
			say((&out.FileErr{Op: "archive", Path: full, Err: errors.New("it is a socket (skipped)")}).Error())
			return true, false
		}
		link := ""
		if m&os.ModeSymlink != 0 {
			link, _ = os.Readlink(full)
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			fail(&out.FileErr{Op: "archive", Path: full, Err: err})
			return true, false
		}
		h.Name = arch
		if fi.IsDir() {
			h.Name += "/"
		}
		h.Uname, h.Gname = "", ""
		var src *os.File
		if m.IsRegular() {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
				k := id{uint64(st.Dev), uint64(st.Ino)}
				if first, seen := links[k]; seen {
					h.Typeflag, h.Linkname, h.Size = tar.TypeLink, first, 0
				} else {
					links[k] = arch
				}
			}
			if h.Typeflag != tar.TypeLink && fi.Size() > 0 {
				// Not through a link swapped in since the Lstat above.
				src, err = openNoFollow(full, fi, false)
				if err != nil {
					fail(&out.FileErr{Op: "read", Path: full, Err: err})
					return false, false
				}
				defer src.Close()
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			broken = err
			return false, false
		}
		if src != nil {
			if _, err := io.Copy(tw, io.LimitReader(src, h.Size)); err != nil {
				broken = err
				return false, false
			}
		}
		return true, fi.IsDir()
	}
	ok, isDir := add(name)
	stack := []string{}
	if ok && isDir {
		stack = append(stack, name)
	}
	for ok && len(stack) > 0 {
		d := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		var names []string
		dst, err := os.Lstat(dir + "/" + d)
		if err == nil {
			names, err = readDirNoFollow(dir+"/"+d, dst)
		}
		if err != nil {
			fail(&out.FileErr{Op: "read", Path: dir + "/" + d, Err: err})
			continue
		}
		for _, n := range names {
			var sub bool
			ok, sub = add(d + "/" + n)
			if !ok {
				break
			}
			if sub {
				stack = append(stack, d+"/"+n)
			}
		}
	}
	if broken == nil {
		broken = tw.Close()
	}
	return errors.Join(append(errs, broken)...)
}
