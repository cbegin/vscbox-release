// Package validate is what vscbox refuses to hand a box: a mount or copy
// source that contains your home directory, a personal folder or a
// credential store (SafeMount), a git key in one of those
// (SafeKey), and a secrets file that is not the file itself
// (SecretsFile). Every comparison is by inode (package paths).
package validate

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

// shellChars is whether s holds a ", ', $ or backquote: values written into
// compose YAML are kept boring.
func shellChars(s string) bool { return strings.ContainsAny(s, "\"'$`") }

func isLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func isDir(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }
func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Mac is where on your Mac the refusals look: $HOME and VSCBOX_HOME, as
// vscbox started with them.
//
// With PastUnenterable (the caller's choice: check's steps, which report
// every problem), a directory on the way that cannot be entered is its
// diagnostic and "", and the judging goes on from there; otherwise it ends
// the command (paths.Cd's error).
type Mac struct {
	Home, VscboxHome string
	PastUnenterable  bool
}

// failed is a failed cd's error where it ends the check, and nil where the
// check goes on past it (PastUnenterable).
func (m Mac) failed(err error) error {
	if m.PastUnenterable {
		return nil
	}
	return err
}

// RefuseMount is the refusal of a mount source p, for why.
func RefuseMount(p, why string) error {
	return out.RefusedErr("refusing to give a box '" + p + "' — " + why + ".\n" +
		"     VSCBox hands over one project tree, never your home directory or anything\n" +
		"     that contains it — by mount or by copy. See: vscbox help")
}

// SafeMount refuses mounts that would give away the
// whole point. This is a blocklist, and a blocklist can only stop what
// someone thought of — so it is deliberately generous in the direction of
// refusing: anything that CONTAINS your home directory, the well-known
// personal folders, and every credential store we know of. Everything else is
// on you.
func SafeMount(mac Mac, m string) error {
	// These values are written into compose YAML; keep them boring.
	if shellChars(m) {
		return out.RefusedErr("mount path contains a quote or shell character, refusing: " + m)
	}
	if !strings.HasPrefix(m, "/") {
		return out.RefusedErr("mount source must be an absolute path (got: '" + m + "')")
	}
	// Resolve symlinks first: a link to $HOME is the obvious bypass. A source
	// that does not exist is refused too — Docker would silently create an
	// empty directory there, which is never what was meant.
	if !exists(m) {
		return out.RefusedErr("mount source does not exist: " + m)
	}
	real, err := paths.Resolve(m)
	if err = mac.failed(err); err != nil {
		return err
	}
	if st, err := os.Stat(m); err == nil && !st.IsDir() {
		// Resolve resolves directory components, not a symlink leaf: follow a
		// file symlink to its target (as Docker does on mount) so a symlink in
		// a project folder pointing into ~/.ssh cannot slip past the check.
		for hops := 0; isLink(real); {
			hops++
			if hops > 40 {
				return out.RefusedErr("mount source is a chain of more than 40 symlinks, refusing: " + m)
			}
			// Trailing newlines in the target are dropped, as everywhere a
			// path is read as a value.
			t, _ := os.Readlink(real)
			t = strings.TrimRight(t, "\n")
			if !strings.HasPrefix(t, "/") {
				t = paths.Dirname(real) + "/" + t
			}
			if isDir(t) {
				if real, err = paths.Cd(t); mac.failed(err) != nil {
					return err
				}
			} else {
				real = paths.CdQuiet(paths.Dirname(t)) + "/" + paths.Basename(t)
			}
		}
	}
	real = strings.TrimSuffix(real, "/")
	if real == "" {
		real = "/"
	}
	home, err := paths.Home(mac.Home)
	if err = mac.failed(err); err != nil {
		return err
	}

	// 1. Your home directory and every directory above it (/Users, /, and the
	//    data-volume aliases of both). Mounting any of these exposes all of
	//    it. /Users is a firmlink onto /System/Volumes/Data/Users, so the walk
	//    is done from both spellings: the data-volume root is an alias of /
	//    that dirname alone never reaches.
	for _, top := range []string{home, "/System/Volumes/Data" + home} {
		if !isDir(top) {
			continue
		}
		for d := top; ; d = paths.Dirname(d) {
			if paths.Same(real, d) {
				return RefuseMount(real, "it contains your home directory")
			}
			if d == "/" {
				break
			}
		}
	}
	// 2. Whole-system roots and the personal folders. A project folder INSIDE
	//    Documents is allowed; Documents itself is not.
	for _, d := range []string{"/private", "/etc", "/var", "/Volumes", "/System", "/System/Volumes",
		"/System/Volumes/Data", "/Library", "/Applications",
		home + "/Documents", home + "/Desktop", home + "/Downloads"} {
		if paths.Same(real, d) {
			return RefuseMount(real, "that defeats the isolation")
		}
	}
	// 3. Credential stores and editor state: refused along with everything
	//    inside them.
	stores := append(paths.CredentialStores(mac.Home), mac.VscboxHome)
	for cur := real; ; cur = paths.Dirname(cur) {
		for _, d := range stores {
			if paths.Same(cur, d) {
				return RefuseMount(real, "it is inside "+d+", which holds credentials or private state")
			}
		}
		if cur == "/" {
			break
		}
	}
	return nil
}

// SafeKey refuses a git key that must not be copied into the container: the
// one thing it must never be is a key from your Mac's own ~/.ssh, or from
// any other credential store.
func SafeKey(mac Mac, k string) error {
	if shellChars(k) {
		return out.RefusedErr("VSCBOX_SSH_KEY contains a quote or shell character, refusing: " + k)
	}
	if !strings.HasPrefix(k, "/") {
		return out.RefusedErr("VSCBOX_SSH_KEY must be an absolute path (got: '" + k + "')")
	}
	if err := safeKeyCheckDir(mac, k, paths.Dirname(k)); err != nil {
		return err
	}
	if clean := filepath.Clean(k); clean != k {
		return safeKeyCheckDir(mac, k, paths.Dirname(clean))
	}
	return nil
}

func safeKeyCheckDir(mac Mac, k, startDir string) error {
	// Walk up to the nearest existing directory so a path under a missing
	// subfolder of a credential store is still judged before mkdir creates it.
	dir := startDir
	for !isDir(dir) {
		parent := paths.Dirname(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	cur := paths.CdQuiet(dir)
	if cur == "" || !strings.HasPrefix(cur, "/") {
		return out.RefusedErr("refusing VSCBOX_SSH_KEY=" + k + " — cannot resolve directory " + dir)
	}
	for {
		if paths.Same(cur, mac.Home+"/.ssh") {
			return out.RefusedErr("refusing VSCBOX_SSH_KEY=" + k + " — that is your Mac's own SSH directory.\n" +
				"     The key is copied into the container, where code you did not write can\n" +
				"     read it. Leave VSCBOX_SSH_KEY unset and vscbox generates a separate one.")
		}
		// Refuse the other host credential stores too: vscbox generates a key
		// at whatever path is named and copies it into the box, so a key under
		// ~/.aws or ~/.gnupg would be created in and read from a store the box
		// must never see into.
		for _, d := range paths.CredentialStores(mac.Home) {
			if paths.Same(cur, d) {
				return out.RefusedErr("refusing VSCBOX_SSH_KEY=" + k + " — it is inside " + d + ", which holds credentials.\n" +
					"     The key is copied into the container. Keep it in " + mac.VscboxHome + "/keys, or leave the setting unset.")
			}
		}
		if cur == "/" {
			break
		}
		parent := paths.Dirname(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// SecretsFile refuses a secrets file that is not the file itself: one is read on
// your Mac and passed into the box. It must be the file itself: a symlink
// planted in the workspace folder would make compose read, and `vscbox secret`
// copy, some other file on your Mac.
func SecretsFile(f string) error {
	if shellChars(f) {
		return out.RefusedErr("VSCBOX_SECRETS_FILE contains a quote or shell character, refusing: " + f)
	}
	if st, err := os.Lstat(f); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return out.RefusedErr(f + " is a symlink. A secrets file must be the file itself;\n" +
			"     point VSCBOX_SECRETS_FILE at the real file instead.")
	}
	if st, err := os.Stat(f); err == nil && !st.Mode().IsRegular() {
		return out.RefusedErr(f + " is not a regular file")
	}
	return nil
}

// ValidVarName is a shell variable's name.
func ValidVarName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
