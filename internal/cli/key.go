package cli

import (
	"os"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
)

// ensureSSHKey is the git key, generated on first use. One key, shared by
// every workspace, and never your own: what bounds the damage is what you
// authorise it for and how fast you can revoke it, not how many copies exist.
//
// For the default key (~/.vscbox/keys/id_ed25519), the private half is
// generated in memory and sealed directly into ~/.vscbox/vault/git-key.vault
// so plaintext never touches disk; only the public key is written to
// ~/.vscbox/keys/id_ed25519.pub. If freshly generated, its private PEM bytes
// are returned so `up` can deliver it without re-decrypting (caller zeroes it).
// Custom VSCBOX_SSH_KEY paths stay user-managed.
func (a *app) ensureSSHKey() (bool, []byte, error) {
	if !a.sshKeyEnabled() {
		return false, nil, nil
	}
	k := a.cfg.SSHKey
	if a.isDefaultSSHKey() {
		if isSymlink(k) {
			return false, nil, out.RefusedErr(k + " is a symlink; refusing to read or write through it")
		}
		if isSymlink(k + ".pub") {
			return false, nil, out.RefusedErr(k + ".pub is a symlink; refusing to read or write through it")
		}
		if hasKey, err := a.hasVaultedGitKey(); err != nil {
			return false, nil, err
		} else if hasKey {
			if !isRegular(k + ".pub") {
				return false, nil, out.RefusedErr("git key is in the vault (" + vault.GitKeyStorePath(a.env.VscboxHome) + ") but " + k + ".pub is missing")
			}
			return true, nil, nil
		}
		// If a vault already exists and a stray plaintext default key is on
		// disk, refuse it rather than silently overwriting or ignoring it.
		if hasVault, err := a.vaultExists(); err != nil {
			return false, nil, err
		} else if hasVault && isRegular(k) {
			return false, nil, out.RefusedErr("plaintext git key found at " + k + " while the vault is active.\n" +
				"     Migrate it with:  vscbox vault migrate")
		}
		// Obtaining the vault public key works locked once the vault exists,
		// and automatically initializes + migrates any existing plaintext key
		// on first use.
		pub, err := a.vaultPublicKey()
		if err != nil {
			return false, nil, err
		}
		// autoInitVault may just have migrated an existing plaintext key.
		if hasKey, err := a.hasVaultedGitKey(); err != nil {
			return false, nil, err
		} else if hasKey {
			if !isRegular(k + ".pub") {
				return false, nil, out.RefusedErr("git key is in the vault (" + vault.GitKeyStorePath(a.env.VscboxHome) + ") but " + k + ".pub is missing")
			}
			return true, nil, nil
		}
		dir := paths.Dirname(k)
		if err := a.makeDirs(dir, currentUmask()); err != nil {
			return false, nil, err
		}
		if e1, e2 := os.Chmod(dir, 0o700), os.Chmod(a.env.VscboxHome, 0o700); e1 != nil || e2 != nil {
			if err := a.setMode(dir, 0o700); err != nil {
				return false, nil, err
			}
		}
		out.Say("No VSCBox SSH key yet — generating one.")
		var hb strings.Builder
		if (tool.Cmd{Env: a.environ(), Name: "hostname", Args: []string{"-s"}, Stdout: &hb, Stderr: tool.Devnull()}).Run() != 0 {
			hb.WriteString("local\n")
		}
		host := tool.Trimmed(hb.String())
		privPEM, pubLine, err := vault.GenerateSSHKey(vault.FormatPubKeyComment(host))
		if err != nil {
			return false, nil, out.FailErr("could not generate SSH key: " + err.Error())
		}
		gs := vault.NewStore(pub.VaultID(), vault.GlobalWorkspace)
		rec, err := pub.Seal(vault.GlobalWorkspace, vault.KindGitKey, vault.GitKeyRecordName, privPEM, vault.RecordMeta{})
		if err != nil {
			clear(privPEM)
			return false, nil, out.FailErr("could not seal git key: " + err.Error())
		}
		gs.Set(rec)
		// Write .pub first (mode 0644) and commit git-key.vault second so a
		// failed .pub write never leaves git-key.vault orphaned without .pub.
		if err := writeNew(k+".pub", strings.NewReader(pubLine)); err != nil {
			clear(privPEM)
			return false, nil, err
		}
		_ = os.Chmod(k+".pub", 0o644)
		if err := vault.SaveStore(vault.GitKeyStorePath(a.env.VscboxHome), gs); err != nil {
			removeFiles(k + ".pub")
			clear(privPEM)
			return false, nil, out.FailErr("could not save git key to vault: " + err.Error())
		}
		out.Ok("created git key (sealed in " + vault.GitKeyStorePath(a.env.VscboxHome) + ")")
		out.Say("")
		out.Say("Add this public key to GitHub (Settings > SSH and GPG keys), or as a")
		out.Say("deploy key on the specific repositories you need:")
		out.Say("")
		out.Say("  " + out.CBld + tool.Trimmed(pubLine) + out.CReset)
		out.Say("")
		return true, privPEM, nil
	}

	// Custom VSCBOX_SSH_KEY path: user-managed file on disk.
	if isRegular(k) {
		return true, nil, nil
	}
	dir := paths.Dirname(k)
	// 0700 on both: makeDirs leaves the parent at the umask default, which is
	// world-readable on a stock macOS account.
	if err := a.makeDirs(dir, currentUmask()); err != nil {
		return false, nil, err
	}
	// Both tried, as each is its own folder; a failure is said only by the
	// retry on dir, which is the one the key needs.
	if e1, e2 := os.Chmod(dir, 0o700), os.Chmod(a.env.VscboxHome, 0o700); e1 != nil || e2 != nil {
		if err := a.setMode(dir, 0o700); err != nil {
			return false, nil, err
		}
	}
	out.Say("No VSCBox SSH key yet — generating one.")
	// hostname -s's answer, and "local" after whatever it printed when it
	// fails.
	var hb strings.Builder
	if (tool.Cmd{Env: a.environ(), Name: "hostname", Args: []string{"-s"}, Stdout: &hb, Stderr: tool.Devnull()}).Run() != 0 {
		hb.WriteString("local\n")
	}
	// A program's output: its trailing newline is not part of the value.
	host := tool.Trimmed(hb.String())
	if !a.quiet("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "vscbox@"+host, "-f", k) {
		return false, nil, out.FailErr("ssh-keygen failed")
	}
	if err := a.setMode(k, 0o600); err != nil {
		return false, nil, err
	}
	out.Ok("created " + k)
	out.Say("")
	out.Say("Add this public key to GitHub (Settings > SSH and GPG keys), or as a")
	out.Say("deploy key on the specific repositories you need:")
	out.Say("")
	pub, _ := readText(k + ".pub")
	// A file's text: NULs and the final newline are not part of the value.
	out.Say("  " + out.CBld + tool.Trimmed(pub) + out.CReset)
	out.Say("")
	return true, nil, nil
}

// cmdKey runs vscbox key — the git key, made if there is none yet,
// and how to register it. Works while the vault is locked once initialized.
func (a *app) cmdKey() error {
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if !a.sshKeyEnabled() {
		out.Say("SSH key support is disabled (VSCBOX_SSH_KEY=none).")
		return nil
	}
	k := a.cfg.SSHKey
	created := "false"
	if a.isDefaultSSHKey() {
		hasKey, herr := a.hasVaultedGitKey()
		if herr != nil {
			return herr
		}
		if !hasKey && !isRegular(k) {
			created = "true"
		}
	} else if !isRegular(k) {
		created = "true"
	}
	if out.Porcelain {
		var priv []byte
		withStdout(devnullFile(), func() { _, priv, err = a.ensureSSHKey() })
		clear(priv)
		if err != nil {
			return err
		}
		pub, _ := readText(k + ".pub")
		// A file's text: NULs and the final newline are not part of the value.
		out.Rec("key", k, tool.Trimmed(pub), created)
		return nil
	}
	_, priv, err := a.ensureSSHKey()
	clear(priv)
	if err != nil {
		return err
	}
	d, r, b := out.CDim, out.CReset, out.CBld
	if a.isDefaultSSHKey() {
		gp := vault.GitKeyStorePath(a.env.VscboxHome)
		out.Say("  " + d + "private" + r + "  " + gp + "  " + d + "(sealed in vault; never leaves your Mac except into workspaces)" + r)
		out.Say("  " + d + "public" + r + "   " + k + ".pub")
	} else {
		out.Say("  " + d + "private" + r + "  " + k + "  " + d + "(never leaves your Mac except into workspaces)" + r)
		out.Say("  " + d + "public" + r + "   " + k + ".pub")
	}
	out.Say("")
	pub, _ := readText(k + ".pub")
	// A file's text: NULs and the final newline are not part of the value.
	out.Say("  " + tool.Trimmed(pub))
	out.Say("")
	out.Say("Register it as a " + b + "deploy key" + r + " on the repositories you need, or on a")
	out.Say("machine user — not on your personal account if you can avoid it.")
	out.Say("Revoke it the moment a workspace looks wrong; regenerate with:")
	if a.isDefaultSSHKey() {
		out.Say("  rm " + vault.GitKeyStorePath(a.env.VscboxHome) + " " + k + ".pub && vscbox key")
	} else {
		out.Say("  rm " + k + "* && vscbox key")
	}
	return nil
}
