package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/ws"
)

// alnum is whether s is non-empty ASCII letters and digits.
func alnum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// readPassword is the editor's password, or a refusal (the error).
func readPassword(p string) (string, error) {
	f := p + "/.password"
	if isSymlink(f) {
		return "", out.RefusedErr(f + " is a symlink; vscbox would read the file it points to into the container")
	}
	// A file that cannot be read ends the command.
	b, err := readText(f)
	if err != nil {
		return "", exitOf(err)
	}
	// Validate raw bytes directly (one line of ASCII alphanumerics with an
	// optional trailing newline); command substitution would strip NUL bytes.
	pw := strings.TrimSuffix(b, "\n")
	if !alnum(pw) {
		return "", out.RefusedErr(f + " does not hold a vscbox password (letters and digits, one line).\n" +
			"     Delete it and run: vscbox up " + basenameOf(p) + "   (a new password is generated)")
	}
	return pw, nil
}

// shasumOf returns the lowercase hex SHA-256 of s.
func shasumOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// passwordInUse is the password the editor was last started with, when .password
// has changed since (`password --new` before `up`). Nothing when they are the
// same, or when that cannot be told. The old value is in .env, which only `up`
// writes; it is believed only when it hashes to the version .applied recorded at
// that start, so a hand-edited .env is never handed out.
func passwordInUse(p string) string {
	af := p + "/.applied"
	if !isRegular(af) || isSymlink(af) {
		return ""
	}
	var was []string
	for _, l := range readFileLines(af) {
		f := strings.Split(l, "\t")
		if len(f) >= 2 && f[0] == "version" && f[1] == "password" {
			if len(f) >= 3 {
				was = append(was, f[2])
			} else {
				was = append(was, "")
			}
		}
	}
	w := strings.TrimRight(strings.Join(was, "\n"), "\n")
	if w == "" {
		return ""
	}
	if v, _ := ws.FileVersion(p + "/.password"); w == v {
		return ""
	}
	e := p + "/.env"
	if !isRegular(e) || isSymlink(e) {
		return ""
	}
	pw := ""
	for _, l := range readFileLines(e) {
		if strings.SplitN(l, "=", 2)[0] == "VSCBOX_PASSWORD" {
			if len(l) > 16 {
				pw = l[16:]
			}
			break
		}
	}
	if !alnum(pw) {
		return ""
	}
	// Whatever wrote .password may or may not have ended it with a line break.
	if shasumOf(pw+"\n") == w || shasumOf(pw) == w {
		return pw
	}
	return ""
}

// passwordPendingInApplied reports whether .applied records a different
// password version than the workspace's current sealed password (i.e.
// `password --new` ran after the last `up`).
func passwordPendingInApplied(p string, sf *vault.StoreFile) bool {
	if sf == nil {
		return false
	}
	af := p + "/.applied"
	if !isRegular(af) || isSymlink(af) {
		return false
	}
	w := appliedField(af, "password")
	cur := sf.PasswordVersion()
	if w == "" || w == "none" || cur == "" {
		return false
	}
	return w != cur
}

// cmdPassword runs vscbox password <name> [--copy | --new].
func (a *app) cmdPassword(args []string) error {
	usage := "usage: vscbox password <name> [--copy | --new]"
	name, mode := "", "print"
	// A loop, so an option before the name, or with no name, is a usage error
	// rather than a refused workspace name "--copy".
	for _, arg := range args {
		switch {
		case arg == "--copy" || arg == "--new":
			if mode != "print" {
				return out.UsageErr(usage)
			}
			mode = arg[2:]
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if isSymlink(p + "/.password") {
		if mode == "new" {
			return out.RefusedErr(p + "/.password is a symlink; refusing to write through it")
		}
		return out.RefusedErr(p + "/.password is a symlink; vscbox would read the file it points to into the container")
	}
	if isSymlink(vault.WorkspaceStorePath(p)) {
		return out.RefusedErr(vault.WorkspaceStorePath(p) + " is a symlink; refusing to read through it")
	}
	if mode == "new" {
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		if hasVault, err := a.vaultExists(); err != nil {
			return err
		} else if hasVault && exists(p+"/.password") {
			return a.refuseStrayPlaintext(p, name)
		}
		pub, err := a.vaultPublicKey()
		if err != nil {
			return err
		}
		sf, err := a.ensureWorkspaceStore(p, name, pub)
		if err != nil {
			return err
		}
		pw, err := genPassword()
		if err != nil {
			return err
		}
		rec, err := pub.Seal(name, vault.KindPassword, vault.PasswordCurrent, []byte(pw), vault.RecordMeta{})
		if err != nil {
			return out.FailErr("could not seal password: " + err.Error())
		}
		sf.Set(rec)
		if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
			return out.FailErr("could not write " + vault.WorkspaceStorePath(p) + ": " + err.Error())
		}
		out.Ok(name + " has a new password. The editor takes it on: " + out.CBld + "vscbox up " + name + out.CReset)
		out.Say("  " + out.CDim + "Every tab signed in to it is signed out then. Get it with: vscbox password " + name + " --copy" + out.CReset)
		return nil
	}
	hasVault, err := a.vaultExists()
	if err != nil {
		return err
	}
	if hasVault && exists(p+"/.password") {
		return a.refuseStrayPlaintext(p, name)
	}
	// Check .vault metadata BEFORE requesting unlock when the vault is already
	// initialized (unless the caller explicitly supplied --vault-fd, whose
	// workspace match must be validated first) so a workspace with no password
	// fails with NotFoundErr without prompting or dialing agent.sock.
	var sf *vault.StoreFile
	if hasVault && a.own.Vault.vaultFD < 0 {
		sf, err = a.workspaceStore(p, name)
		if err != nil {
			return err
		}
		if sf == nil {
			return out.NotFoundErr("no password set for " + name + " (run: vscbox up " + name + ")")
		}
		if _, has := sf.Get(vault.KindPassword, vault.PasswordCurrent); !has {
			return out.NotFoundErr("no password set for " + name + " (run: vscbox up " + name + ")")
		}
	}
	b, err := a.vaultBundleFor(name, p, "password", "password", nil, false)
	if err != nil {
		return err
	}
	if sf == nil {
		sf, err = a.workspaceStore(p, name)
		if err != nil {
			return err
		}
	}
	if sf == nil {
		return out.NotFoundErr("no password set for " + name + " (run: vscbox up " + name + ")")
	}
	if _, has := sf.Get(vault.KindPassword, vault.PasswordCurrent); !has {
		return out.NotFoundErr("no password set for " + name + " (run: vscbox up " + name + ")")
	}
	if b.Password == "" {
		if a.own.Vault.bundle != nil {
			return out.RefusedErr("vault bundle is missing password for workspace " + name)
		}
		return out.NotFoundErr("no password set for " + name + " (run: vscbox up " + name + ")")
	}
	pw := b.Password
	if passwordPendingInApplied(p, sf) {
		if a.own.Vault.bundle != nil && sf != nil && b.AppliedPassword == "" {
			if _, has := sf.Get(vault.KindPassword, vault.PasswordApplied); has {
				return out.RefusedErr("vault bundle is missing applied password for workspace " + name)
			}
		}
		if b.AppliedPassword != "" && b.AppliedPassword != b.Password {
			pw = b.AppliedPassword
			out.Warn(name + " has a new password saved, which the editor takes on: vscbox up " + name + "\n" +
				"     Until then it still takes this one, which is the one given here.")
		}
	}
	if !alnum(pw) {
		return out.RefusedErr(vault.WorkspaceStorePath(p) + " does not hold a valid vscbox password (letters and digits, one line).\n" +
			"     Replace it with: vscbox password " + name + " --new")
	}
	switch mode {
	case "copy":
		if _, ok := a.lookPath("pbcopy"); !ok {
			return out.NotFoundErr("pbcopy is not on PATH, so there is no clipboard to copy to. Print it instead: vscbox password " + name)
		}
		if (tool.Cmd{Env: a.environ(), Name: "pbcopy", Stdin: strings.NewReader(pw)}).Run() != 0 {
			return out.FailErr("pbcopy failed; nothing was copied")
		}
		out.Ok("the password for " + name + " is on the clipboard")
	default:
		if out.Porcelain {
			out.Rec("password", pw)
		} else {
			io.WriteString(out.Stdout, pw+"\n")
		}
	}
	return nil
}

// cmdPubkey runs vscbox pubkey [<name>] — the git key's public
// half, as a workspace sees it or as the global config sets it.
func (a *app) cmdPubkey(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	var err error
	if name != "" {
		p, err := a.requireWS(name)
		if err != nil {
			return err
		}
		if a, err = a.loadWorkspace(p); err != nil {
			return err
		}
	} else if a, err = a.loadGlobal(); err != nil {
		return err
	}
	if !a.sshKeyEnabled() {
		return out.RefusedErr("SSH key support is disabled (VSCBOX_SSH_KEY=none)")
	}
	k := a.cfg.SSHKey
	if !isRegular(k + ".pub") {
		return out.NotFoundErr("no key yet — run: vscbox key")
	}
	if out.Porcelain {
		// A public key that cannot be read is said, and is an empty
		// field; the command goes on.
		b, _ := readText(k + ".pub")
		// A file's text: NULs and the final newline are not part of the value.
		out.Rec("key", k, tool.Trimmed(b), "false")
		return nil
	}
	// The key as far as it was read, then the end: the read's failure was
	// said where it happened.
	b, err := readText(k + ".pub")
	io.WriteString(out.Stdout, b)
	if err != nil {
		return exitOf(err)
	}
	return nil
}
