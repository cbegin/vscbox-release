// Package lock is the workspace lock: one command at a time per
// workspace, from a terminal and the web console alike. The lock on disk is
// a directory made with mkdir (atomic: one maker wins), holding a `holder`
// file of four lines — pid, the pid's start time as ps reports it, the
// command, and when it started: plain lines a person can read, and the
// start time is what lets Stale tell a reused pid from its holder.
package lock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

// Holder is who takes a lock: the command it records (VSCBOX_CMDLINE, never
// a secret) and the environment ps is given to read its start time.
type Holder struct {
	Cmdline string
	Env     []string
}

// HolderStart is when that process started, as ps reports
// it. With the pid, this is what identifies the holder: a pid alone can be
// reused. env is the environment ps is given, the one vscbox gives every
// program it runs.
func HolderStart(pid int, env []string) string {
	c := exec.Command("ps", "-o", "lstart=", "-p", strconv.Itoa(pid))
	c.Env = env
	b, _ := c.Output()
	// Spaces trimmed from each line, and the trailing newlines dropped.
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(strings.TrimLeft(l, " "), " ")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// line is line n of file (from 1), or "" when there is none.
func line(file string, n int) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	ls := strings.Split(string(b), "\n")
	if n > len(ls) {
		return ""
	}
	return ls[n-1]
}

// olderThanAMinute is whether d was last modified more than a minute ago.
func olderThanAMinute(d string) bool {
	st, err := os.Lstat(d)
	if err != nil {
		return false
	}
	return time.Since(st.ModTime()) > time.Minute
}

// Stale is true if its holder is gone — not running, or running
// with another start time (the pid was reused). A lock with no holder file yet
// is only stale once it is a minute old: the holder writes it a moment after
// the mkdir, and a lock seen in that moment belongs to someone. env is
// HolderStart's.
func Stale(d string, env []string) bool {
	if !isFile(d + "/holder") {
		return olderThanAMinute(d)
	}
	pidS, start := line(d+"/holder", 1), line(d+"/holder", 2)
	if pidS == "" || strings.Trim(pidS, "0123456789") != "" {
		return true
	}
	pid, err := strconv.Atoi(pidS)
	if err != nil {
		return true
	}
	// kill -0: a pid that cannot be signalled, for whatever reason, is gone.
	if syscall.Kill(pid, 0) != nil {
		return true
	}
	return HolderStart(pid, env) != start
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// mkdirPrivate is a folder only you can read, made under umask 077 whatever
// the caller's.
func mkdirPrivate(d string) error {
	old := syscall.Umask(077)
	defer syscall.Umask(old)
	return os.Mkdir(d, 0o777)
}

// Take takes it, reclaiming it if its holder is gone. False if
// someone holds it. Reclaiming is done under a second mkdir lock, with the
// holder checked again inside it, so two commands that both find the same
// stale lock cannot both take it: the obvious rename-then-mkdir lets the second
// steal the fresh lock the first just made.
func Take(d string, h Holder) bool {
	if mkdirPrivate(d) == nil {
		writeHolder(d, h)
		return true
	}
	if !Stale(d, h.Env) {
		return false
	}
	// A reclaim that was itself killed part-way would block every later one.
	if olderThanAMinute(d + ".reclaim") {
		os.RemoveAll(d + ".reclaim")
	}
	if os.Mkdir(d+".reclaim", 0o777) != nil {
		return false
	}
	if Stale(d, h.Env) {
		os.RemoveAll(d)
		if mkdirPrivate(d) == nil {
			writeHolder(d, h)
			os.Remove(d + ".reclaim")
			return true
		}
	}
	os.Remove(d + ".reclaim")
	return false
}

// writeHolder is this vscbox's pid and start time, the
// command it is running and when, written beside the holder and renamed over
// it, so a reader sees all four lines or none. The command line never holds a
// secret (secrets arrive on stdin).
func writeHolder(d string, h Holder) {
	pid := os.Getpid()
	tmp := d + "/holder." + strconv.Itoa(pid)
	body := strconv.Itoa(pid) + "\n" + HolderStart(pid, h.Env) + "\n" + "vscbox " + h.Cmdline + "\n" + time.Now().Format("15:04:05") + "\n"
	old := syscall.Umask(077)
	err := os.WriteFile(tmp, []byte(body), 0o666)
	syscall.Umask(old)
	if err == nil {
		// Renamed over the holder, so a reader sees the old file or the
		// new one whole. A folder at holder is a failure, said: d was made
		// 0700 by this process a moment before, so only a race puts one
		// there.
		if err := os.Rename(tmp, d+"/holder"); err != nil {
			out.DiagErr(&out.FileErr{Op: "rename " + tmp + " to", Path: d + "/holder", Err: err})
		}
	}
}

// Release releases only a lock this process holds. `destroy` removes
// the folder the lock is in, which is fine: there is then nothing to remove.
func Release(d string) {
	if !isFile(d+"/holder") || line(d+"/holder", 1) != strconv.Itoa(os.Getpid()) {
		return
	}
	os.RemoveAll(d)
}

// Refuse is the busy error (exit 4), naming who holds it.
func Refuse(d, what string) error {
	who, pid, at := "another command", "", ""
	if isFile(d + "/holder") {
		pid, who, at = line(d+"/holder", 1), line(d+"/holder", 3), line(d+"/holder", 4)
	}
	held := ""
	if pid != "" {
		held = " (pid " + pid
		if at != "" {
			held += ", started " + at
		}
		held += ")"
	}
	return out.BusyErr(what + " is busy: `" + who + "`" + held + ". Try again when it finishes.")
}

var (
	held   = map[string]bool{}
	vmHeld = map[string]int{}
)

// Workspace holds this workspace's lock for the rest of this
// command. Re-entrant: `restart` runs `up`, and `allow` runs `up` too, inside
// one lock.
func Workspace(ws string, h Holder) error {
	d := ws + "/.lock"
	if held[d] {
		return nil
	}
	if !Take(d, h) {
		return Refuse(d, filepath.Base(ws))
	}
	held[d] = true
	out.OnExit(func() {
		delete(held, d)
		Release(d)
	})
	return nil
}

// VMStartDir is the lock for starting one VM, in
// VSCBOX_HOME (home).
func VMStartDir(home, profile string) string {
	if profile == "" {
		profile = "default"
	}
	return home + "/.lock-vm-" + profile
}

// vmLockLabel returns the human-readable VM label for lock refusals:
// "" or "default" -> "VM default", "vscbox-<name>" -> "VM <name>".
func vmLockLabel(profile string) string {
	if profile == "" || profile == "default" {
		return "VM default"
	}
	if strings.HasPrefix(profile, "vscbox-") && len(profile) > len("vscbox-") {
		return "VM " + strings.TrimPrefix(profile, "vscbox-")
	}
	return "VM " + profile
}

// ensureLockHome ensures VSCBOX_HOME exists as a real (non-symlink) directory
// before any lock directory or holder file is created inside it, refusing
// symlinks or non-directories with exit 3 instead of following them.
func ensureLockHome(home string) error {
	h := home
	if h != "/" {
		h = strings.TrimRight(h, "/")
	}
	if h == "" {
		return out.RefusedErr("VSCBOX_HOME is empty")
	}
	st, err := os.Lstat(h)
	switch {
	case err == nil:
		if st.Mode()&os.ModeSymlink != 0 {
			return out.RefusedErr(h + " is a symlink; refusing to use it")
		}
		if !st.IsDir() {
			return out.RefusedErr(h + " is not a directory")
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(h, 0o700); err != nil {
			return out.FailErr("could not create " + h + ": " + out.ErrText(err))
		}
		_ = os.Chmod(h, 0o700)
	default:
		return out.FailErr("cannot inspect " + h + ": " + out.ErrText(err))
	}
	f, err := paths.OpenDirNoFollow(h)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(h + " is a symlink; refusing to use it")
		}
		return out.FailErr("cannot open " + h + ": " + out.ErrText(err))
	}
	_ = f.Close()
	return nil
}

// VMStart takes the lock for one VM in VSCBOX_HOME (home): serializing
// concurrent `colima start` calls and VM lifecycle/config edits (`vm create`,
// `vm start`, `vm stop`, `vm restart`, `vm delete`, `vm set`, `new --vm`,
// `set VSCBOX_VM=`). Refcounted and re-entrant within the same process, so
// outer callers (`vm create --start`, `vm restart`, `down --stop-vm`) keep
// their lock across inner acquire/release pairs (`ensureRuntime`) until their
// own release or scope exit.
func VMStart(home, profile string, h Holder) error {
	d := VMStartDir(home, profile)
	if vmHeld[d] > 0 {
		vmHeld[d]++
		return nil
	}
	if err := ensureLockHome(home); err != nil {
		return err
	}
	if !Take(d, h) {
		return Refuse(d, vmLockLabel(profile))
	}
	vmHeld[d] = 1
	out.OnExit(func() {
		delete(vmHeld, d)
		Release(d)
	})
	return nil
}

// VMStartHeld reports whether this process already holds the lock for profile.
func VMStartHeld(home, profile string) bool {
	return vmHeld[VMStartDir(home, profile)] > 0
}

// VMStartRelease decrements the VM start lock nesting depth and releases the
// lock on disk only when the outermost acquire has been released.
func VMStartRelease(home, profile string) {
	d := VMStartDir(home, profile)
	n := vmHeld[d]
	if n <= 0 {
		return
	}
	if n > 1 {
		vmHeld[d] = n - 1
		return
	}
	delete(vmHeld, d)
	Release(d)
}

// Vault takes a vault-wide lock in VSCBOX_HOME (home) so two concurrent
// first-run vault initializations cannot race and overwrite vault.json.
func Vault(home string, h Holder) error {
	d := home + "/.lock-vault"
	if held[d] {
		return nil
	}
	if err := ensureLockHome(home); err != nil {
		return err
	}
	if !Take(d, h) {
		return Refuse(d, "The vault")
	}
	held[d] = true
	out.OnExit(func() {
		delete(held, d)
		Release(d)
	})
	return nil
}

// HolderLine is "<command> (pid N, started T)" if the
// workspace is held by a live command, for `list`. env is HolderStart's.
func HolderLine(ws string, env []string) string {
	d := ws + "/.lock"
	if st, err := os.Stat(d); err != nil || !st.IsDir() || !isFile(d+"/holder") || Stale(d, env) {
		return ""
	}
	return line(d+"/holder", 3) + " (pid " + line(d+"/holder", 1) + ", started " + line(d+"/holder", 4) + ")"
}

// VMHolderLine is "<command> (pid N, started T)" if the VM lock for profile in
// VSCBOX_HOME (home) is held by a live command, for `vm list`.
func VMHolderLine(home, profile string, env []string) string {
	d := VMStartDir(home, profile)
	if st, err := os.Stat(d); err != nil || !st.IsDir() || !isFile(d+"/holder") || Stale(d, env) {
		return ""
	}
	return line(d+"/holder", 3) + " (pid " + line(d+"/holder", 1) + ", started " + line(d+"/holder", 4) + ")"
}
