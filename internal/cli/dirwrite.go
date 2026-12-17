package cli

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

// beforeWriteInDir is a test seam invoked right before a pinned directory
// write, rename, or remove. Tests use it to swap the directory path on disk
// for a symlink to an outside directory and prove the pinned *os.Root still
// acts only on the original directory inode.
var beforeWriteInDir func(dirPath, base string)

// renameInDir renames srcBase to dstBase within the pinned directory dir,
// whose path is dirPath, failing with the error to say. It is a
// package-level seam so unit tests can simulate a failed rename mid-write.
var renameInDir = func(dir *os.Root, dirPath, srcBase, dstBase string) error {
	if err := dir.Rename(srcBase, dstBase); err != nil {
		return &out.FileErr{Op: "rename " + dirPath + "/" + srcBase + " to", Path: dirPath + "/" + dstBase, Err: err}
	}
	return nil
}

// removeFileIn unlinks a single non-directory entry inside the pinned
// directory dir, as fsafe.RemoveFile does: missing is fine, a folder is
// refused; a failure is said, and is false.
func removeFileIn(dir *os.Root, dirPath, base string) bool {
	if beforeWriteInDir != nil {
		beforeWriteInDir(dirPath, base)
	}
	full := dirPath + "/" + base
	st, err := dir.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return true
		}
		sayFileErr("remove", full, err)
		return false
	}
	if st.IsDir() {
		sayFileErr("remove", full, syscall.EISDIR)
		return false
	}
	if err := dir.Remove(base); err != nil && !os.IsNotExist(err) {
		sayFileErr("remove", full, err)
		return false
	}
	return true
}

// writeNoClobberIn creates a new mode-600 file inside the pinned directory dir
// with O_CREAT|O_EXCL|O_NOFOLLOW, refusing any existing entry or symlink.
// Any copy or close error removes the partial file and is returned.
func writeNoClobberIn(dir *os.Root, dirPath, base string, r io.Reader) error {
	full := dirPath + "/" + base
	fh, err := dir.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if os.IsExist(err) {
			sayFileErr("write", full, errors.New("it is already there"))
		} else {
			sayFileErr("write", full, err)
		}
		return err
	}
	_, copyErr := io.Copy(fh, r)
	closeErr := fh.Close()
	if copyErr != nil || closeErr != nil {
		if copyErr == nil {
			copyErr = closeErr
		}
		sayFileErr("write", full, copyErr)
		_ = dir.Remove(base)
		return copyErr
	}
	return nil
}

// writeNewIn replaces base inside the pinned directory dir with a new mode-600
// file, never following a symlink at the parent directory or at base itself.
func writeNewIn(dir *os.Root, dirPath, base string, r io.Reader) error {
	if beforeWriteInDir != nil {
		beforeWriteInDir(dirPath, base)
	}
	full := dirPath + "/" + base
	if !removeFileIn(dir, dirPath, base) {
		return out.FailErr("could not replace " + full + " (vscbox writes it; is it a directory?)")
	}
	if err := writeNoClobberIn(dir, dirPath, base, r); err != nil {
		if os.IsExist(err) {
			return out.FailErr("could not write " + full + ": something else created it while vscbox was writing it")
		}
		return out.FailErr("could not write " + full + ": " + out.ErrText(err))
	}
	return nil
}

// writeAtomicIn atomically replaces base inside the pinned directory dir by
// creating a noclobber temporary file in dir and renaming it over base via the
// pinned directory file descriptor.
//
// A stale temporary it cannot remove is said, and ends the write unless
// pastStale: then the write is tried anyway, so its own failure, with the
// reason, is what the user reads (`password --new`).
func writeAtomicIn(dir *os.Root, dirPath, base, content string, pastStale bool) error {
	if beforeWriteInDir != nil {
		beforeWriteInDir(dirPath, base)
	}
	full := dirPath + "/" + base
	if st, err := dir.Lstat(base); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return out.RefusedErr(full + " is a symlink. vscbox writes the file itself, never through a link.")
		}
		if st.IsDir() {
			return out.RefusedErr(full + " is a directory; refusing to replace it")
		}
	}
	tmpBase := "." + base + ".vscbox-new." + strconv.Itoa(os.Getpid())
	if !removeFileIn(dir, dirPath, tmpBase) && !pastStale {
		return exitOf(out.StatusErr(1))
	}
	if err := writeNoClobberIn(dir, dirPath, tmpBase, strings.NewReader(content)); err != nil {
		removeFileIn(dir, dirPath, tmpBase)
		return out.FailErr("could not write " + dirPath + "/" + tmpBase)
	}
	if err := renameInDir(dir, dirPath, tmpBase, base); err != nil {
		out.DiagErr(err)
		removeFileIn(dir, dirPath, tmpBase)
		return out.FailErr("could not replace " + full)
	}
	return nil
}

// openFileKindDir opens and pins the directory that holds files of the given
// kind under workspace p (p itself for compose/egress, p/image for dockerfile,
// p/services for service:*). When create is true, a missing image/ or
// services/ folder is created mode 0700 relative to p's pinned dirfd. When
// create is false and the subfolder does not exist, it returns (nil, "", false)
// so callers can emit their NotFound message. Any symlink or concurrent swap is
// refused (the error).
func openFileKindDir(p, kind string, create bool) (*os.Root, string, bool, error) {
	wsRoot, err := paths.OpenDirNoFollow(p)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return nil, "", false, out.RefusedErr(p + " is a symlink; refusing to write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return nil, "", false, out.RefusedErr(p + " changed while opening; refusing to write through it")
		}
		return nil, "", false, out.FailErr("could not open " + p + ": " + out.ErrText(err))
	}
	switch {
	case kind == "dockerfile":
		defer wsRoot.Close()
		var sub *os.Root
		if create {
			sub, err = paths.EnsureSubdirNoFollow(wsRoot, "image", 0o700)
		} else {
			sub, err = paths.OpenSubdirNoFollow(wsRoot, "image")
		}
		if err != nil {
			if errors.Is(err, paths.ErrSymlink) {
				return nil, "", false, out.RefusedErr(p + "/image is a symlink. It is the build context, so it must be a real folder.")
			}
			if errors.Is(err, paths.ErrDirChanged) {
				return nil, "", false, out.RefusedErr(p + "/image changed while opening; refusing to write through it")
			}
			if !create && os.IsNotExist(err) {
				return nil, "", false, nil
			}
			return nil, "", false, out.FailErr("could not open " + p + "/image: " + out.ErrText(err))
		}
		return sub, p + "/image", true, nil
	case strings.HasPrefix(kind, "service:"):
		defer wsRoot.Close()
		var sub *os.Root
		if create {
			sub, err = paths.EnsureSubdirNoFollow(wsRoot, "services", 0o700)
		} else {
			sub, err = paths.OpenSubdirNoFollow(wsRoot, "services")
		}
		if err != nil {
			if errors.Is(err, paths.ErrSymlink) {
				return nil, "", false, out.RefusedErr(p + "/services is a symlink; refusing to write through it")
			}
			if errors.Is(err, paths.ErrDirChanged) {
				return nil, "", false, out.RefusedErr(p + "/services changed while opening; refusing to write through it")
			}
			if !create && os.IsNotExist(err) {
				return nil, "", false, nil
			}
			return nil, "", false, out.FailErr("could not open " + p + "/services: " + out.ErrText(err))
		}
		return sub, p + "/services", true, nil
	default:
		return wsRoot, p, true, nil
	}
}

// historyKeepIn keeps the version a write replaces in <h>/.history/<kind>
// using pinned directory descriptors for both <h>/.history and the source
// file's parent directory. srcDir must be non-nil.
//
// A history folder that cannot be made, or an old copy that cannot be
// removed, is a failed command, which ends it.
func (a *app) historyKeepIn(h, kind string, srcDir *os.Root, srcBase, f string) error {
	if srcDir == nil {
		return out.RefusedErr("cannot keep history for " + f + " without a pinned parent directory")
	}
	d := h + "/.history"
	n := historyName(kind)
	hRoot, err := paths.OpenDirNoFollow(h)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(h + " is a symlink; refusing to keep history through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.RefusedErr(h + " changed while opening; refusing to keep history through it")
		}
		sayFileErr("open", h, err)
		return exitOf(out.StatusErr(1))
	}
	defer hRoot.Close()
	histDir, err := paths.EnsureSubdirNoFollow(hRoot, ".history", 0o700)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(d + " is a symlink; refusing to keep history through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.RefusedErr(d + " changed while opening; refusing to keep history through it")
		}
		sayFileErr("make", d, err)
		return exitOf(out.StatusErr(1))
	}
	defer histDir.Close()
	if !removeFileIn(histDir, d, n) {
		return exitOf(out.StatusErr(1))
	}
	if !removeFileIn(histDir, d, n+".absent") {
		return exitOf(out.StatusErr(1))
	}
	st, err := srcDir.Lstat(srcBase)
	if err == nil && st.Mode().IsRegular() {
		fh, err := srcDir.OpenFile(srcBase, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			sayFileErr("read", f, err)
			return out.CodeErr(1)
		}
		defer fh.Close()
		return writeNewIn(histDir, d, n, fh)
	}
	return writeNewIn(histDir, d, n+".absent", strings.NewReader(""))
}
