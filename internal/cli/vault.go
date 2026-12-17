package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/lock"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/ws"
)

// vaultSession is shared across a.copy()/a.fresh() for one vscbox invocation
// so unlocking once (or reading --vault-fd once) serves the whole command,
// including multi-workspace operations like `vm restart` and `secret copy`.
type vaultSession struct {
	passphraseFD int
	vaultFD      int
	passReader   *bufio.Reader
	passFile     *os.File
	priv         *vault.PrivateKey
	bundle       *vault.Bundle
	bundleRead   bool
	lockedWS     []string // workspace paths already locked by caller (avoid self-deadlock during auto-init)
}

func newVaultSession() *vaultSession {
	return &vaultSession{passphraseFD: -1, vaultFD: -1}
}

func (vs *vaultSession) markLocked(p string) {
	vs.lockedWS = append(vs.lockedWS, p)
	out.OnExit(func() {
		for i := len(vs.lockedWS) - 1; i >= 0; i-- {
			if vs.lockedWS[i] == p {
				vs.lockedWS = append(vs.lockedWS[:i], vs.lockedWS[i+1:]...)
				return
			}
		}
	})
}

func (vs *vaultSession) isLockedBySelf(p string) bool {
	for _, lp := range vs.lockedWS {
		if lp == p || paths.Same(lp, p) {
			return true
		}
	}
	return false
}

func (vs *vaultSession) closeFD() {
	if vs == nil || vs.passFile == nil {
		return
	}
	if vs.passphraseFD != 0 {
		vs.passFile.Close()
	}
	vs.passFile = nil
	vs.passReader = nil
}

// clearBundle wipes sensitive fields in b recursively.
func clearBundle(b *vault.Bundle) {
	if b == nil {
		return
	}
	b.Workspace = ""
	b.Password = ""
	b.AppliedPassword = ""
	b.EgressCAKey = ""
	b.GitKey = ""
	if b.Secrets != nil {
		clear(b.Secrets)
		b.Secrets = nil
	}
	for k, sub := range b.Workspaces {
		clearBundle(sub)
		delete(b.Workspaces, k)
	}
	b.Workspaces = nil
}

// Close wipes any unlocked private key or cached bundle and closes any opened
// passphrase fd. Registered once at process top level (main.go) so inner
// out.Scope() calls never wipe the key prematurely while the command is still
// running.
func (vs *vaultSession) Close() {
	if vs == nil {
		return
	}
	if vs.priv != nil {
		vs.priv.Close()
		vs.priv = nil
	}
	if vs.bundle != nil {
		clearBundle(vs.bundle)
		vs.bundle = nil
	}
	vs.bundleRead = false
	vs.closeFD()
}

// readPassFD reads one line from --passphrase-fd N. On fd 0 (stdin), reads one
// byte at a time so nothing past the first newline is buffered away from a
// subsequent interactive confirmation (`readAnswer`).
func (vs *vaultSession) readPassFD() (string, error) {
	if vs.passphraseFD < 0 {
		return "", errors.New("no passphrase fd")
	}
	var line string
	if vs.passphraseFD == 0 {
		var b []byte
		one := make([]byte, 1)
		gotAny := false
		for {
			n, err := os.Stdin.Read(one)
			if n > 0 {
				gotAny = true
				if one[0] == '\n' {
					break
				}
				b = append(b, one[0])
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return "", out.FailErr("could not read passphrase from fd 0: " + out.ErrText(err))
			}
		}
		if !gotAny {
			return "", out.RefusedErr("empty passphrase from --passphrase-fd 0")
		}
		line = string(b)
	} else {
		if vs.passReader == nil {
			f := os.NewFile(uintptr(vs.passphraseFD), "passphrase-fd")
			if f == nil {
				return "", out.FailErr("could not open --passphrase-fd " + strconv.Itoa(vs.passphraseFD))
			}
			vs.passFile = f
			vs.passReader = bufio.NewReader(f)
		}
		var err error
		line, err = vs.passReader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", out.FailErr("could not read passphrase from fd " + strconv.Itoa(vs.passphraseFD) + ": " + out.ErrText(err))
		}
		if errors.Is(err, io.EOF) && line == "" {
			return "", out.RefusedErr("empty passphrase from --passphrase-fd " + strconv.Itoa(vs.passphraseFD))
		}
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", out.RefusedErr("empty passphrase")
	}
	return line, nil
}

// warnWeakPassphrase warns (without blocking) when a newly chosen passphrase is
// short: against an offline copy of vault.json, security rests on passphrase strength.
func warnWeakPassphrase(pass string) {
	if len(pass) < 12 {
		out.Warn("short vault passphrase (under 12 characters) — against a copied vault.json, offline resistance depends on passphrase length")
	}
}

// writeVaultPassphraseNotice clarifies on interactive terminal prompts that this
// passphrase belongs strictly to vscbox's local secrets vault and must not be
// an OS, FileVault, Keychain, or password-safe vault key.
func (a *app) writeVaultPassphraseNotice(creating bool) {
	vp := a.tildeHome(vault.HeaderPath(a.env.VscboxHome))
	msg := "Note: this is not your OS, FileVault, Keychain, or password-safe vault key — it is a dedicated passphrase for vscbox secrets (" + vp + ") and should be different from those and all others."
	if creating {
		msg = "Note: this is not your OS, FileVault, Keychain, or password-safe vault key — choose a dedicated passphrase for vscbox secrets (" + vp + ") that is different from those and all others."
	}
	io.WriteString(out.Stderr, out.CRed+msg+out.CReset+"\n")
}

func promptPassphraseLine(prompt string) (string, error) {
	io.WriteString(out.Stderr, prompt)
	p := readHidden()
	io.WriteString(out.Stderr, "\n")
	p = strings.TrimRight(p, "\r\n")
	if p == "" {
		return "", out.RefusedErr("empty passphrase")
	}
	return p, nil
}

func (a *app) promptPassphrase(prompt string) (string, error) {
	if !stdinTerminal() || out.Porcelain {
		return "", out.LockedErr("vault is locked — run in a terminal, unlock the console, or pass --passphrase-fd N")
	}
	a.writeVaultPassphraseNotice(false)
	return promptPassphraseLine(prompt)
}

func (a *app) promptNewPassphrase(prompt1, prompt2 string) (string, error) {
	if !stdinTerminal() || out.Porcelain {
		return "", out.LockedErr("vault is not initialized — run `vscbox vault init` in a terminal, unlock the console, or pass --passphrase-fd N")
	}
	a.writeVaultPassphraseNotice(true)
	p1, err := promptPassphraseLine(prompt1)
	if err != nil {
		return "", err
	}
	p2, err := promptPassphraseLine(prompt2)
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", out.RefusedErr("passphrases do not match")
	}
	return p1, nil
}

// defaultSSHKeyPath is ~/.vscbox/keys/id_ed25519.
func (a *app) defaultSSHKeyPath() string {
	return a.env.VscboxHome + "/keys/id_ed25519"
}

// isDefaultSSHKey reports whether the workspace's configured SSH key is the
// vscbox-managed default key (which lives sealed in ~/.vscbox/vault/git-key.vault).
// Compares by inode on both the file itself and its parent directory + basename
// so symlink/firmlink aliases still match after migration removes the plaintext file.
func (a *app) isDefaultSSHKey() bool {
	if !a.sshKeyEnabled() {
		return false
	}
	def := a.defaultSSHKeyPath()
	if a.cfg.SSHKey == def || paths.Same(a.cfg.SSHKey, def) {
		return true
	}
	return filepath.Base(a.cfg.SSHKey) == filepath.Base(def) &&
		paths.Same(filepath.Dir(a.cfg.SSHKey), filepath.Dir(def))
}

// vaultExists checks whether ~/.vscbox/vault/vault.json exists, converting
// symlink/format errors into vscbox refusals.
func (a *app) vaultExists() (bool, error) {
	ok, err := vault.Exists(a.env.VscboxHome)
	if err != nil {
		if errors.Is(err, vault.ErrSymlink) || errors.Is(err, vault.ErrNotRegular) {
			return false, out.RefusedErr(err.Error())
		}
		return false, out.FailErr("could not check vault: " + out.ErrText(err))
	}
	return ok, nil
}

// vaultLoadHeader loads vault.json without unlocking.
func (a *app) vaultLoadHeader() (*vault.VaultFile, error) {
	vf, err := vault.LoadHeader(a.env.VscboxHome)
	if err != nil {
		if errors.Is(err, vault.ErrSymlink) || errors.Is(err, vault.ErrNotRegular) || errors.Is(err, vault.ErrInvalidFormat) {
			return nil, out.RefusedErr("vault header (" + vault.HeaderPath(a.env.VscboxHome) + "): " + err.Error())
		}
		return nil, out.FailErr("could not read " + vault.HeaderPath(a.env.VscboxHome) + ": " + out.ErrText(err))
	}
	return vf, nil
}

// vaultPublicKey returns the vault's public key for sealing new values (works
// locked once the vault exists). If no vault exists yet, it triggers first-run
// initialization and automatic migration of any existing plaintext secrets.
func (a *app) vaultPublicKey() (*vault.PublicKey, error) {
	if a.own.Vault.priv != nil {
		return a.own.Vault.priv.PublicKey()
	}
	ok, err := a.vaultExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		pk, err := a.autoInitVault()
		if err != nil {
			return nil, err
		}
		return pk.PublicKey()
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return nil, err
	}
	pub, err := vf.PublicKeyOf()
	if err != nil {
		return nil, out.RefusedErr("vault header is invalid: " + err.Error())
	}
	return pub, nil
}

// unlockWithPassphrase unlocks vf with pass, translating ErrPublicKeyTampered
// to a loud SECURITY ERROR distinct from a wrong passphrase.
func (a *app) unlockWithPassphrase(vf *vault.VaultFile, pass string) (*vault.PrivateKey, error) {
	pk, err := vf.Unlock(pass)
	if err != nil {
		if errors.Is(err, vault.ErrPublicKeyTampered) {
			return nil, out.RefusedErr("SECURITY ERROR: " + err.Error() + "\n" +
				"     Do not enter new secrets until you have inspected " + vault.HeaderPath(a.env.VscboxHome) + ".")
		}
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return nil, out.RefusedErr("wrong vault passphrase")
		}
		return nil, out.RefusedErr("could not unlock vault: " + err.Error())
	}
	return pk, nil
}

// vaultUnlock unlocks the vault into memory (reusing an existing unlock in the
// same process), or triggers first-run initialization + auto-migration if no
// vault exists yet.
func (a *app) vaultUnlock() (*vault.PrivateKey, error) {
	if a.own.Vault.priv != nil {
		return a.own.Vault.priv, nil
	}
	ok, err := a.vaultExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return a.autoInitVault()
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return nil, err
	}
	var pass string
	if a.own.Vault.passphraseFD >= 0 {
		pass, err = a.own.Vault.readPassFD()
		a.own.Vault.closeFD()
	} else {
		pass, err = a.promptPassphrase("vscbox vault passphrase (input is hidden): ")
	}
	if err != nil {
		return nil, err
	}
	pk, err := a.unlockWithPassphrase(vf, pass)
	if err != nil {
		return nil, err
	}
	a.own.Vault.priv = pk
	return pk, nil
}

// autoInitVault initializes the vault on first use and atomically migrates any
// existing plaintext secret files into it.
func (a *app) autoInitVault() (*vault.PrivateKey, error) {
	if a.own.Vault.vaultFD >= 0 {
		return nil, out.LockedErr("vault is not initialized — run `vscbox vault init` or set it up in the console")
	}
	var pass string
	var err error
	if a.own.Vault.passphraseFD >= 0 {
		pass, err = a.own.Vault.readPassFD()
		a.own.Vault.closeFD()
	} else {
		if !stdinTerminal() || out.Porcelain {
			return nil, out.LockedErr("vault is not initialized — run `vscbox vault init` in a terminal, unlock the console, or pass --passphrase-fd N")
		}
		out.Say("No vscbox vault yet — choose a passphrase to encrypt your vscbox secrets.")
		out.Say("Any existing plaintext secret files will be migrated into the vault automatically.")
		out.Say("")
		pass, err = a.promptNewPassphrase("Choose a vscbox vault passphrase (input is hidden): ", "Confirm vscbox vault passphrase: ")
	}
	if err != nil {
		return nil, err
	}
	if err := a.initAndMigrateVault(pass); err != nil {
		return nil, err
	}
	return a.own.Vault.priv, nil
}

// vaultReadBundle reads a Bundle from --vault-fd N once and caches it.
func (a *app) vaultReadBundle() (*vault.Bundle, error) {
	vs := a.own.Vault
	if vs.bundleRead {
		return vs.bundle, nil
	}
	fd := vs.vaultFD
	if fd < 0 {
		return nil, errors.New("no vault fd")
	}
	var f *os.File
	if fd == 0 {
		f = os.Stdin
	} else {
		f = os.NewFile(uintptr(fd), "vault-fd")
		if f == nil {
			return nil, out.FailErr("could not open --vault-fd " + strconv.Itoa(fd))
		}
		defer f.Close()
	}
	b, err := vault.ReadBundle(f)
	if err != nil {
		return nil, out.RefusedErr("invalid vault bundle on --vault-fd " + strconv.Itoa(fd) + ": " + err.Error())
	}
	vs.bundle = b
	vs.bundleRead = true
	return b, nil
}

// extractWorkspaceBundle returns the single-workspace Bundle for wsName from b
// (which may be a single-workspace bundle or a multi-workspace bundle carrying
// a shared top-level GitKey).
func extractWorkspaceBundle(b *vault.Bundle, wsName string) (*vault.Bundle, error) {
	if b == nil {
		return nil, out.RefusedErr("vault bundle does not contain values for workspace " + wsName)
	}
	if b.Workspace == wsName {
		return b, nil
	}
	if b.Workspaces != nil {
		if sub, ok := b.Workspaces[wsName]; ok && sub != nil {
			if sub.GitKey == "" && b.GitKey != "" {
				cp := *sub
				cp.GitKey = b.GitKey
				return &cp, nil
			}
			return sub, nil
		}
	}
	return nil, out.RefusedErr("vault bundle does not contain values for workspace " + wsName)
}

func (a *app) decryptWorkspaceWithPassphrase(wsName, wsDir string, needGitKey bool) (*vault.Bundle, error) {
	pk, err := a.vaultUnlock()
	if err != nil {
		return nil, err
	}
	sf, err := a.loadWorkspaceStore(wsDir, wsName, pk.VaultID())
	if err != nil {
		return nil, err
	}
	var gitStore *vault.StoreFile
	if needGitKey && a.isDefaultSSHKey() {
		gitStore, err = a.loadGitKeyStore(pk.VaultID())
		if err != nil {
			return nil, err
		}
	}
	b, err := vault.DecryptWorkspace(pk, wsName, sf, gitStore)
	if err != nil {
		return nil, out.RefusedErr("could not decrypt " + wsName + "'s vault: " + err.Error())
	}
	return b, nil
}

// vaultBundleFor returns the decrypted Bundle for workspace (wsName at wsDir)
// from: (1) an already-cached bundle from --vault-fd or an earlier console
// approval in this process, (2) --vault-fd, (3) an already-unlocked key or
// explicit --passphrase-fd (never dialing agent.sock), (4) first-run auto-init,
// (5) terminal approval through an unlocked web console on agent.sock, or (6)
// passphrase unlock fallback.
func (a *app) vaultBundleFor(wsName, wsDir, command, scope string, keys []string, needGitKey bool) (*vault.Bundle, error) {
	if a.own.Vault.bundle != nil {
		return extractWorkspaceBundle(a.own.Vault.bundle, wsName)
	}
	if a.own.Vault.vaultFD >= 0 {
		b, err := a.vaultReadBundle()
		if err != nil {
			return nil, err
		}
		return extractWorkspaceBundle(b, wsName)
	}
	if a.own.Vault.priv != nil || a.own.Vault.passphraseFD >= 0 {
		return a.decryptWorkspaceWithPassphrase(wsName, wsDir, needGitKey)
	}
	ok, err := a.vaultExists()
	if err != nil {
		return nil, err
	}
	if !ok {
		if _, err := a.autoInitVault(); err != nil {
			return nil, err
		}
		return a.decryptWorkspaceWithPassphrase(wsName, wsDir, needGitKey)
	}
	if command != "" && scope != "" {
		b, fallback, err := a.requestConsoleBundle(agentRequest{
			Action:    "request",
			Command:   command,
			Workspace: wsName,
			Scope:     scope,
			Keys:      keys,
		})
		if err != nil {
			return nil, err
		}
		if !fallback {
			sub, err := extractWorkspaceBundle(b, wsName)
			if err != nil {
				return nil, err
			}
			a.own.Vault.bundle = b
			return sub, nil
		}
	}
	return a.decryptWorkspaceWithPassphrase(wsName, wsDir, needGitKey)
}

// vaultMultiBundle prepares decrypted values for all workspaces before
// `vscbox vm restart` stops anything, requesting one multi-workspace approval
// from the web console when available (cached in a.own.Vault.bundle so each
// restarted workspace's `cmdUp` reuses it without prompting again).
func (a *app) vaultMultiBundle(workspaces []string) error {
	if a.own.Vault.bundle != nil {
		for _, n := range workspaces {
			if _, err := extractWorkspaceBundle(a.own.Vault.bundle, n); err != nil {
				return err
			}
		}
		return nil
	}
	if a.own.Vault.vaultFD >= 0 {
		b, err := a.vaultReadBundle()
		if err != nil {
			return err
		}
		for _, n := range workspaces {
			if _, err := extractWorkspaceBundle(b, n); err != nil {
				return err
			}
		}
		return nil
	}
	if a.own.Vault.priv != nil || a.own.Vault.passphraseFD >= 0 {
		_, err := a.vaultUnlock()
		return err
	}
	ok, err := a.vaultExists()
	if err != nil {
		return err
	}
	if !ok {
		_, err := a.autoInitVault()
		return err
	}
	b, fallback, err := a.requestConsoleBundle(agentRequest{
		Action:     "request",
		Command:    "vm restart",
		Scope:      "multi",
		Workspaces: workspaces,
	})
	if err != nil {
		return err
	}
	if !fallback {
		for _, n := range workspaces {
			if _, err := extractWorkspaceBundle(b, n); err != nil {
				return err
			}
		}
		a.own.Vault.bundle = b
		return nil
	}
	_, err = a.vaultUnlock()
	return err
}

// validateBundleForUp verifies that a --vault-fd bundle supplies every value
// already recorded in <wsDir>/.vault (readable while locked) so a partial
// bundle never silently overwrites a stored password or delivers empty secrets.
func (a *app) validateBundleForUp(wsName, wsDir string, b *vault.Bundle, egressOnly, needGitKey bool, proxies []secrets.Proxy) error {
	sf, err := a.workspaceStore(wsDir, wsName)
	if err != nil {
		return err
	}
	if sf != nil {
		if !egressOnly {
			if _, has := sf.Get(vault.KindPassword, vault.PasswordCurrent); has && b.Password == "" {
				return out.RefusedErr("vault bundle is missing password for workspace " + wsName)
			}
			if b.Password != "" && !alnum(b.Password) {
				return out.RefusedErr(vault.WorkspaceStorePath(wsDir) + " does not hold a valid vscbox password (letters and digits, one line).\n" +
					"     Replace it with: vscbox password " + wsName + " --new")
			}
		}
		if !a.usesExternalSecretsFile() {
			if egressOnly {
				for _, px := range proxies {
					if _, has := sf.Get(vault.KindSecret, px.Key); has {
						if _, ok := b.Secrets[px.Key]; !ok {
							return out.RefusedErr("vault bundle is missing secret " + px.Key + " for workspace " + wsName)
						}
					}
				}
			} else {
				for _, k := range sf.SecretKeys() {
					if _, ok := b.Secrets[k]; !ok {
						return out.RefusedErr("vault bundle is missing secret " + k + " for workspace " + wsName)
					}
				}
			}
		}
		if len(proxies) > 0 {
			if rec, has := sf.Get(vault.KindEgressCA, vault.EgressCAKeyName); has {
				wantDomains := proxyDomains(proxies)
				if slices.Equal(rec.Domains, wantDomains) && rec.CertPEM != "" && caValidBytes([]byte(rec.CertPEM), 2592000*time.Second) {
					if b.EgressCAKey == "" {
						return out.RefusedErr("vault bundle is missing egress CA key for workspace " + wsName)
					}
					if !caKeyMatchesCert([]byte(b.EgressCAKey), []byte(rec.CertPEM)) {
						return out.RefusedErr(vault.WorkspaceStorePath(wsDir) + ": egress CA certificate does not match private key")
					}
				}
			}
		}
	}
	if !egressOnly && needGitKey && a.isDefaultSSHKey() {
		hasKey, herr := a.hasVaultedGitKey()
		if herr != nil {
			return herr
		}
		if hasKey && b.GitKey == "" {
			return out.RefusedErr("vault bundle is missing shared git key")
		}
	}
	return nil
}

// workspaceStore loads <wsDir>/.vault without unlocking. Returns (nil, nil) if
// absent. When vault.json exists, verifies VaultID matches.
func (a *app) workspaceStore(wsDir, wsName string) (*vault.StoreFile, error) {
	wantID := ""
	if ok, err := a.vaultExists(); err != nil {
		return nil, err
	} else if ok {
		vf, err := a.vaultLoadHeader()
		if err != nil {
			return nil, err
		}
		wantID = vf.ID
	}
	return a.loadWorkspaceStore(wsDir, wsName, wantID)
}

func (a *app) loadWorkspaceStore(wsDir, wsName, wantVaultID string) (*vault.StoreFile, error) {
	sp := vault.WorkspaceStorePath(wsDir)
	sf, err := vault.LoadStore(sp, wsName, wantVaultID)
	if err != nil {
		if errors.Is(err, vault.ErrSymlink) {
			return nil, out.RefusedErr(sp + " is a symlink; refusing to read through it")
		}
		if errors.Is(err, vault.ErrNotRegular) {
			return nil, out.RefusedErr(sp + " is not a regular file")
		}
		if errors.Is(err, vault.ErrTampered) {
			return nil, out.RefusedErr(sp + " does not belong to workspace " + wsName + " in this vault (copied or tampered)")
		}
		if errors.Is(err, vault.ErrInvalidFormat) {
			return nil, out.RefusedErr(sp + " is not a valid vault file: " + err.Error())
		}
		sayFileErr("read", sp, err)
		return nil, exitOf(out.StatusErr(1))
	}
	return sf, nil
}

func (a *app) loadGitKeyStore(wantVaultID string) (*vault.StoreFile, error) {
	gp := vault.GitKeyStorePath(a.env.VscboxHome)
	sf, err := vault.LoadStore(gp, vault.GlobalWorkspace, wantVaultID)
	if err != nil {
		if errors.Is(err, vault.ErrSymlink) {
			return nil, out.RefusedErr(gp + " is a symlink; refusing to read through it")
		}
		if errors.Is(err, vault.ErrNotRegular) {
			return nil, out.RefusedErr(gp + " is not a regular file")
		}
		if errors.Is(err, vault.ErrTampered) || errors.Is(err, vault.ErrInvalidFormat) {
			return nil, out.RefusedErr(gp + " is invalid or belongs to a different vault")
		}
		sayFileErr("read", gp, err)
		return nil, exitOf(out.StatusErr(1))
	}
	return sf, nil
}

// hasVaultedGitKey reports whether the default git key is stored in the vault,
// propagating symlink or format/tamper refusals rather than hiding them.
func (a *app) hasVaultedGitKey() (bool, error) {
	ok, err := a.vaultExists()
	if err != nil || !ok {
		return false, err
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return false, err
	}
	gs, err := a.loadGitKeyStore(vf.ID)
	if err != nil || gs == nil {
		return false, err
	}
	_, has := gs.Get(vault.KindGitKey, vault.GitKeyRecordName)
	return has, nil
}

// workspaceSecretMeta returns non-secret metadata for every secret in wsDir,
// plus whether the workspace is backed by the vault (true) rather than a
// legacy or external plaintext .secrets file (false). Works while locked.
func (a *app) workspaceSecretMeta(wsDir, wsName string) ([]secrets.SecretMeta, bool, error) {
	if a.usesExternalSecretsFile() {
		return nil, false, nil
	}
	sf, err := a.workspaceStore(wsDir, wsName)
	if err != nil {
		return nil, false, err
	}
	if sf != nil {
		var meta []secrets.SecretMeta
		for _, r := range sf.Records {
			if r.Kind != vault.KindSecret {
				continue
			}
			meta = append(meta, secrets.SecretMeta{
				Key:         r.Name,
				ProxyOK:     r.ProxyOK,
				Placeholder: r.Placeholder,
			})
		}
		return meta, true, nil
	}
	hasVault, err := a.vaultExists()
	if err != nil {
		return nil, false, err
	}
	if hasVault {
		return nil, true, nil
	}
	return nil, false, nil
}

// workspaceSecretKeys returns the deduplicated secret key names for wsDir,
// reading from .vault when the vault is active (works locked), from the
// explicit VSCBOX_SECRETS_FILE when configured, or from legacy .secrets before
// vault initialization.
func (a *app) workspaceSecretKeys(wsDir, wsName string) ([]string, error) {
	meta, fromVault, err := a.workspaceSecretMeta(wsDir, wsName)
	if err != nil {
		return nil, err
	}
	if fromVault {
		ks := make([]string, 0, len(meta))
		for _, m := range meta {
			ks = append(ks, m.Key)
		}
		return ks, nil
	}
	f := a.secretsFileFor(wsDir)
	if !isRegular(f) {
		return nil, nil
	}
	return uniqueKeys(f)
}

// workspaceProxySecrets resolves the workspace's proxy secrets without
// unlocking the vault (using .vault metadata when the vault is active, or
// secrets.ProxySecretsTo for an external VSCBOX_SECRETS_FILE or pre-migration
// workspace).
func (a *app) workspaceProxySecrets(wsDir, wsName string, emit func(secrets.Proxy)) ([]secrets.Proxy, error) {
	meta, fromVault, err := a.workspaceSecretMeta(wsDir, wsName)
	if err != nil {
		return nil, err
	}
	var res []secrets.Proxy
	collect := func(x secrets.Proxy) {
		res = append(res, x)
		if emit != nil {
			emit(x)
		}
	}
	if fromVault {
		err = secrets.ProxySecretsFromMeta(wsDir, a.secretsSettings(), meta, collect)
		return res, err
	}
	err = secrets.ProxySecretsTo(wsDir, a.secretsSettings(), collect)
	return res, err
}

// precheckWorkspaceProxySecrets validates proxy bindings & allowlist before
// unlocking the vault or stopping containers, buffering stderr and flushing it
// only on error so warnings are not printed twice when renderOverride runs.
func (a *app) precheckWorkspaceProxySecrets(wsDir, wsName string) ([]secrets.Proxy, error) {
	var preProxies []secrets.Proxy
	var preErr error
	if r, w, err := os.Pipe(); err == nil {
		savedStderr := out.Stderr
		out.Stderr = w
		done := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(r)
			r.Close()
			done <- b
		}()
		preProxies, preErr = a.workspaceProxySecrets(wsDir, wsName, nil)
		out.Stderr = savedStderr
		w.Close()
		captured := <-done
		if preErr != nil {
			_, _ = out.Stderr.Write(captured)
		}
	} else {
		preProxies, preErr = a.workspaceProxySecrets(wsDir, wsName, nil)
	}
	if preErr != nil {
		if err := a.stmt(preErr); err != nil {
			return nil, err
		}
	}
	return preProxies, nil
}

// workspaceVaultEnvOK validates secrets.bindings and every secret name stored
// in <wsDir>/.vault while locked (no reserved editor variables, valid names,
// valid secrets.bindings even under VSCBOX_EGRESS=open).
func (a *app) workspaceVaultEnvOK(wsDir, wsName string) error {
	bs, err := secrets.Bindings(wsDir)
	if err != nil && !out.IsStatus(err) {
		return err
	}
	_ = bs
	meta, fromVault, err := a.workspaceSecretMeta(wsDir, wsName)
	if err != nil {
		return err
	}
	if !fromVault {
		return nil
	}
	sp := vault.WorkspaceStorePath(wsDir)
	for _, m := range meta {
		if !validate.ValidVarName(m.Key) {
			return out.RefusedErr(m.Key + " in " + sp + " is not a valid environment variable name")
		}
		if secrets.IsReservedEditorVar(m.Key) {
			return out.RefusedErr(m.Key + " is set by vscbox itself in the editor's environment and cannot be set in " + sp)
		}
	}
	return nil
}

// ensureWorkspaceStore loads <wsDir>/.vault or creates a new empty StoreFile
// for sealing.
func (a *app) ensureWorkspaceStore(wsDir, wsName string, pub *vault.PublicKey) (*vault.StoreFile, error) {
	sf, err := a.loadWorkspaceStore(wsDir, wsName, pub.VaultID())
	if err != nil {
		return nil, err
	}
	if sf == nil {
		sf = vault.NewStore(pub.VaultID(), wsName)
	}
	return sf, nil
}

// workspacePlaintextPaths returns any stray plaintext secret files in wsDir
// (.secrets, .password, .egress-ca.pem), checking symlinks first so a planted
// symlink is always refused with its specific message.
func checkWorkspacePlaintext(wsDir string) (plain []string, err error) {
	for _, f := range []struct {
		name, path, msg string
	}{
		{".secrets", wsDir + "/.secrets", " is a symlink. A secrets file must be the file itself"},
		{".password", wsDir + "/.password", " is a symlink; refusing to read or write through it"},
		{".egress-ca.pem", wsDir + "/.egress-ca.pem", " is a symlink. It holds the workspace CA's private key, so it must be the file itself."},
	} {
		if isSymlink(f.path) {
			return nil, out.RefusedErr(f.path + f.msg)
		}
		if exists(f.path) {
			if !isRegular(f.path) {
				return nil, out.RefusedErr(f.path + " is not a regular file")
			}
			plain = append(plain, f.name)
		}
	}
	return plain, nil
}

// refuseStrayPlaintext refuses a workspace that still has plaintext secret
// files on disk once a vault exists.
func (a *app) refuseStrayPlaintext(wsDir, name string) error {
	plain, err := checkWorkspacePlaintext(wsDir)
	if err != nil {
		return err
	}
	if len(plain) == 0 {
		return nil
	}
	return out.RefusedErr("plaintext secret file(s) found in " + wsDir + " (" + strings.Join(plain, ", ") + ").\n" +
		"     The vault is active, so plaintext files are not read. Migrate them with:\n" +
		"       vscbox vault migrate " + name)
}

// parsePlaintextCA parses a legacy .egress-ca.pem file into its bound domains,
// private key PEM, and certificate PEM.
func parsePlaintextCA(f string) (domains []string, keyPEM, certPEM string, err error) {
	if isSymlink(f) {
		return nil, "", "", out.RefusedErr(f + " is a symlink")
	}
	fh, rerr := os.OpenFile(f, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if rerr != nil {
		if errors.Is(rerr, syscall.ELOOP) {
			return nil, "", "", out.RefusedErr(f + " is a symlink")
		}
		sayFileErr("read", f, rerr)
		return nil, "", "", exitOf(out.StatusErr(1))
	}
	defer fh.Close()
	if st, serr := fh.Stat(); serr != nil || !st.Mode().IsRegular() {
		return nil, "", "", out.RefusedErr(f + " is not a regular file")
	}
	data, rerr := io.ReadAll(fh)
	if rerr != nil {
		sayFileErr("read", f, rerr)
		return nil, "", "", exitOf(out.StatusErr(1))
	}
	defer clear(data)
	lines := ascii.Lines(string(data))
	if len(lines) > 0 && strings.HasPrefix(lines[0], "# vscbox egress CA for: ") {
		domains = strings.Fields(strings.TrimPrefix(lines[0], "# vscbox egress CA for: "))
		sort.Strings(domains)
		domains = slices.Compact(domains)
	}
	rest := data
	var keyBuf, certBuf bytes.Buffer
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch {
		case strings.Contains(blk.Type, "PRIVATE KEY"):
			pem.Encode(&keyBuf, blk)
		case blk.Type == "CERTIFICATE":
			pem.Encode(&certBuf, blk)
		}
	}
	if keyBuf.Len() == 0 || certBuf.Len() == 0 {
		return nil, "", "", out.RefusedErr(f + " does not hold both a private key and a certificate")
	}
	return domains, keyBuf.String(), certBuf.String(), nil
}

// workspacePlan holds the validated plaintext values read from one workspace
// before any vault file is staged.
type workspaceMigrationPlan struct {
	name            string
	dir             string
	secrets         map[string]string
	secretKeys      []string
	password        string
	appliedPassword string
	caDomains       []string
	caKeyPEM        string
	caCertPEM       string
	hadPlainSecrets bool
	hadPlainPass    bool
	hadPlainCA      bool
}

func (a *app) planWorkspaceMigration(wsDir, name string) (*workspaceMigrationPlan, error) {
	pl := &workspaceMigrationPlan{
		name:    name,
		dir:     wsDir,
		secrets: map[string]string{},
	}
	// 1. .secrets
	sf := wsDir + "/.secrets"
	if isSymlink(sf) {
		return nil, out.RefusedErr(sf + " is a symlink; refusing to migrate through it")
	}
	if exists(sf) {
		if err := validate.SecretsFile(sf); err != nil {
			return nil, err
		}
		if !secrets.Readable(sf) {
			return nil, out.RefusedErr(sf + " cannot be read (check its owner and mode)")
		}
		ks, err := uniqueKeys(sf)
		if err != nil {
			return nil, err
		}
		for _, k := range ks {
			if secrets.IsReservedEditorVar(k) {
				return nil, out.RefusedErr(k + " is set by vscbox itself in the editor's environment and cannot be migrated from " + sf)
			}
			v, err := secrets.Value(sf, k)
			if err != nil {
				return nil, err
			}
			pl.secrets[k] = v
			pl.secretKeys = append(pl.secretKeys, k)
		}
		pl.hadPlainSecrets = true
	}
	// 2. .password (and any older applied password in .env)
	pf := wsDir + "/.password"
	if isSymlink(pf) {
		return nil, out.RefusedErr(pf + " is a symlink; refusing to migrate through it")
	}
	if exists(pf) {
		pw, err := readPassword(wsDir)
		if err != nil {
			return nil, err
		}
		pl.password = pw
		if old := passwordInUse(wsDir); old != "" && old != pw {
			pl.appliedPassword = old
		}
		pl.hadPlainPass = true
	}
	// 3. .egress-ca.pem
	cf := wsDir + "/.egress-ca.pem"
	if isSymlink(cf) {
		return nil, out.RefusedErr(cf + " is a symlink; refusing to migrate through it")
	}
	if exists(cf) {
		doms, kpem, cpem, err := parsePlaintextCA(cf)
		if err != nil {
			return nil, err
		}
		pl.caDomains, pl.caKeyPEM, pl.caCertPEM = doms, kpem, cpem
		pl.hadPlainCA = true
	}
	return pl, nil
}

func (p *workspaceMigrationPlan) hasAnything() bool {
	return p.hadPlainSecrets || p.hadPlainPass || p.hadPlainCA
}

func sealSecretRecord(pub *vault.PublicKey, wsName, key, val string) (vault.Record, error) {
	proxyOK := secrets.ProxyValueOK(val)
	ph := ""
	if proxyOK {
		ph = secrets.Placeholder(wsName, key, val)
	}
	return pub.Seal(wsName, vault.KindSecret, key, []byte(val), vault.RecordMeta{
		ProxyOK:     proxyOK,
		Placeholder: ph,
	})
}

// sealMigrationIntoStore seals all values in pl into sf (refusing collisions
// unless force is true). Returns the plaintext map for round-trip verification.
func sealMigrationIntoStore(pub *vault.PublicKey, sf *vault.StoreFile, pl *workspaceMigrationPlan, force bool) (map[string]string, error) {
	expected := map[string]string{}
	for _, k := range pl.secretKeys {
		if !force {
			if _, exists := sf.Get(vault.KindSecret, k); exists {
				return nil, out.RefusedErr(pl.name + ": secret " + k + " already exists in .vault (pass --force to overwrite)")
			}
		}
		rec, err := sealSecretRecord(pub, pl.name, k, pl.secrets[k])
		if err != nil {
			return nil, err
		}
		sf.Set(rec)
		expected[vault.KindSecret+"/"+k] = pl.secrets[k]
	}
	if pl.hadPlainPass {
		if !force {
			if _, exists := sf.Get(vault.KindPassword, vault.PasswordCurrent); exists {
				return nil, out.RefusedErr(pl.name + ": password already exists in .vault (pass --force to overwrite)")
			}
		}
		rec, err := pub.Seal(pl.name, vault.KindPassword, vault.PasswordCurrent, []byte(pl.password), vault.RecordMeta{})
		if err != nil {
			return nil, err
		}
		sf.Set(rec)
		expected[vault.KindPassword+"/"+vault.PasswordCurrent] = pl.password
		if pl.appliedPassword != "" {
			arec, err := pub.Seal(pl.name, vault.KindPassword, vault.PasswordApplied, []byte(pl.appliedPassword), vault.RecordMeta{})
			if err != nil {
				return nil, err
			}
			sf.Set(arec)
			expected[vault.KindPassword+"/"+vault.PasswordApplied] = pl.appliedPassword
		}
	}
	if pl.hadPlainCA {
		if !force {
			if _, exists := sf.Get(vault.KindEgressCA, vault.EgressCAKeyName); exists {
				return nil, out.RefusedErr(pl.name + ": egress CA already exists in .vault (pass --force to overwrite)")
			}
		}
		rec, err := pub.Seal(pl.name, vault.KindEgressCA, vault.EgressCAKeyName, []byte(pl.caKeyPEM), vault.RecordMeta{
			CertPEM: pl.caCertPEM,
			Domains: pl.caDomains,
		})
		if err != nil {
			return nil, err
		}
		sf.Set(rec)
		expected[vault.KindEgressCA+"/"+vault.EgressCAKeyName] = pl.caKeyPEM
	}
	return expected, nil
}

// initAndMigrateVault creates a new vault with passphrase and atomically
// migrates every workspace's plaintext secret files and the default git key.
// A failure anywhere before commit leaves all plaintext files untouched and no
// vault on disk.
func (a *app) initAndMigrateVault(passphrase string) error {
	// Serialize concurrent first-run initializations with a vault-wide lock and
	// re-check vault existence under it; the scope releases it plus workspace
	// locks when init returns.
	defer out.Scope()()
	if err := a.stmt(lock.Vault(a.env.VscboxHome, a.holder())); err != nil {
		return err
	}
	if ok, err := a.vaultExists(); err != nil {
		return err
	} else if ok {
		return out.RefusedErr("vault already exists at " + vault.HeaderPath(a.env.VscboxHome) + " (use `vscbox vault status`, `passphrase`, `migrate`, or `reset`)")
	}
	warnWeakPassphrase(passphrase)
	g, err := a.loadGlobal()
	if err != nil {
		return err
	}

	// Discover workspaces under WorkspacesDir and take locks (skipping the one
	// already locked by our caller, if any).
	wsDir := g.cfg.WorkspacesDir
	var workspaces []struct{ name, dir string }
	if isDirectory(wsDir) && !isSymlink(wsDir) {
		for _, d := range entries(wsDir, "") {
			if isSymlink(d) || !isDirectory(d) {
				continue
			}
			if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
				continue
			}
			n := basenameOf(d)
			if !ws.ValidName(n) {
				continue
			}
			workspaces = append(workspaces, struct{ name, dir string }{n, d})
		}
	}

	for _, w := range workspaces {
		if a.own.Vault.isLockedBySelf(w.dir) {
			continue
		}
		if err := a.stmt(a.lockWorkspace(w.dir)); err != nil {
			return err
		}
	}

	// Phase 1: read and validate all plaintext files BEFORE creating anything.
	var plans []*workspaceMigrationPlan
	for _, w := range workspaces {
		pl, err := a.planWorkspaceMigration(w.dir, w.name)
		if err != nil {
			return err
		}
		if pl.hasAnything() {
			plans = append(plans, pl)
		}
	}
	defKey := a.defaultSSHKeyPath()
	var gitKeyBytes []byte
	hadPlainGitKey := false
	if isSymlink(defKey) {
		return out.RefusedErr(defKey + " is a symlink; refusing to migrate through it")
	}
	if exists(defKey) {
		if !isRegular(defKey) {
			return out.RefusedErr(defKey + " is not a regular file")
		}
		b, err := os.ReadFile(defKey)
		if err != nil {
			sayFileErr("read", defKey, err)
			return exitOf(out.StatusErr(1))
		}
		if len(b) == 0 {
			return out.RefusedErr(defKey + " is empty")
		}
		gitKeyBytes = b
		hadPlainGitKey = true
		defer clear(gitKeyBytes)
	}

	// Phase 2: create the vault key pair & header, seal all records, and
	// round-trip verify every sealed record BEFORE staging anything to disk.
	vf, pk, err := vault.Create(passphrase)
	if err != nil {
		return out.RefusedErr("could not create vault: " + err.Error())
	}
	commitOK := false
	defer func() {
		if !commitOK {
			pk.Close()
		}
	}()
	pub, err := pk.PublicKey()
	if err != nil {
		return out.FailErr(err.Error())
	}

	type plannedStore struct {
		plan     *workspaceMigrationPlan
		path     string
		store    *vault.StoreFile
		expected map[string]string
	}
	var stores []plannedStore
	for _, pl := range plans {
		sf := vault.NewStore(vf.ID, pl.name)
		exp, err := sealMigrationIntoStore(pub, sf, pl, true)
		if err != nil {
			return err
		}
		// Round-trip verify every record opens back to the exact plaintext.
		for _, rec := range sf.Records {
			pt, err := pk.Open(pl.name, rec.Kind, rec.Name, rec)
			if err != nil || string(pt) != exp[rec.Kind+"/"+rec.Name] {
				clear(pt)
				return out.FailErr("vault self-verification failed for " + pl.name + " " + rec.Kind + "/" + rec.Name + "; nothing was written")
			}
			clear(pt)
		}
		stores = append(stores, plannedStore{
			plan:     pl,
			path:     vault.WorkspaceStorePath(pl.dir),
			store:    sf,
			expected: exp,
		})
	}
	var gitStore *vault.StoreFile
	if hadPlainGitKey {
		gitStore = vault.NewStore(vf.ID, vault.GlobalWorkspace)
		rec, err := pub.Seal(vault.GlobalWorkspace, vault.KindGitKey, vault.GitKeyRecordName, gitKeyBytes, vault.RecordMeta{})
		if err != nil {
			return out.FailErr("could not seal git key: " + err.Error())
		}
		gitStore.Set(rec)
		pt, err := pk.Open(vault.GlobalWorkspace, vault.KindGitKey, vault.GitKeyRecordName, rec)
		if err != nil || !bytes.Equal(pt, gitKeyBytes) {
			clear(pt)
			return out.FailErr("vault self-verification failed for git key; nothing was written")
		}
		clear(pt)
	}

	// Phase 3: stage every file to temp names beside their destinations.
	var staged []*vault.StagedFile
	abortAll := func() {
		for _, s := range staged {
			s.Abort()
		}
	}
	stHeader, err := vault.StageHeader(a.env.VscboxHome, vf)
	if err != nil {
		abortAll()
		return out.FailErr("could not stage vault header: " + err.Error())
	}
	staged = append(staged, stHeader)

	var stGit *vault.StagedFile
	if gitStore != nil {
		stGit, err = vault.StageStore(vault.GitKeyStorePath(a.env.VscboxHome), gitStore)
		if err != nil {
			abortAll()
			return out.FailErr("could not stage git key store: " + err.Error())
		}
		staged = append(staged, stGit)
	}
	stStores := make([]*vault.StagedFile, len(stores))
	for i, ps := range stores {
		st, err := vault.StageStore(ps.path, ps.store)
		if err != nil {
			abortAll()
			return out.FailErr("could not stage " + ps.path + ": " + err.Error())
		}
		stStores[i] = st
		staged = append(staged, st)
	}

	// Phase 4: commit staged stores first, then vault.json last. If any commit
	// fails before vault.json commits, roll back committed store files so no
	// vault exists and all plaintext files remain intact.
	var committedPaths []string
	rollbackCommitted := func() {
		abortAll()
		for _, cp := range committedPaths {
			_ = os.Remove(cp)
		}
	}
	for i, st := range stStores {
		if err := st.Commit(); err != nil {
			rollbackCommitted()
			return out.FailErr("could not commit " + stores[i].path + ": " + err.Error())
		}
		committedPaths = append(committedPaths, stores[i].path)
	}
	if stGit != nil {
		if err := stGit.Commit(); err != nil {
			rollbackCommitted()
			return out.FailErr("could not commit git key store: " + err.Error())
		}
		committedPaths = append(committedPaths, vault.GitKeyStorePath(a.env.VscboxHome))
	}
	if err := stHeader.CommitExclusive(); err != nil {
		rollbackCommitted()
		if errors.Is(err, os.ErrExist) {
			return out.RefusedErr("vault already exists at " + vault.HeaderPath(a.env.VscboxHome))
		}
		return out.FailErr("could not commit vault header: " + err.Error())
	}

	// Keep pk unlocked for this process (wiped by top-level vaultSession.Close).
	commitOK = true
	a.own.Vault.priv = pk

	// Phase 5: remove migrated plaintext originals and scrub existing generated
	// .env / compose.override.yaml files across EVERY workspace so zero
	// plaintext remains on disk (even in workspaces whose .secrets/.password
	// had already been deleted).
	migratedDirs := map[string]bool{}
	for _, ps := range stores {
		migratedDirs[ps.plan.dir] = true
		a.cleanupMigratedWorkspace(ps.plan, ps.store)
	}
	for _, w := range workspaces {
		if !migratedDirs[w.dir] {
			a.scrubLegacyGeneratedFiles(w.dir, w.name)
		}
	}
	if hadPlainGitKey {
		removeFiles(defKey)
	}

	// Report what was done (never values).
	out.Ok("vault initialized at " + vault.HeaderPath(a.env.VscboxHome) + " (PBKDF2-SHA256, " + strconv.Itoa(vf.KDF.Iterations) + " iterations)")
	for _, ps := range stores {
		var parts []string
		if ps.plan.hadPlainSecrets {
			parts = append(parts, strconv.Itoa(len(ps.plan.secretKeys))+" secret(s)")
		}
		if ps.plan.hadPlainPass {
			parts = append(parts, "password")
		}
		if ps.plan.hadPlainCA {
			parts = append(parts, "egress CA")
		}
		out.Ok("migrated " + ps.plan.name + ": " + strings.Join(parts, ", "))
	}
	if hadPlainGitKey {
		out.Ok("migrated git key (" + defKey + " -> " + vault.GitKeyStorePath(a.env.VscboxHome) + ")")
	}
	return nil
}

// scrubLegacyGeneratedFiles strips VSCBOX_PASSWORD from any existing .env and
// re-renders (or removes) any legacy compose.override.yaml containing inline
// secrets or CA keys, warning clearly if scrubbing fails so no plaintext file
// is left behind silently.
func (a *app) scrubLegacyGeneratedFiles(wsDir, wsName string) {
	envf := wsDir + "/.env"
	if isRegular(envf) && !isSymlink(envf) {
		orig, rerr := os.ReadFile(envf)
		if rerr != nil {
			out.Warn("could not read " + envf + " to scrub VSCBOX_PASSWORD: " + out.ErrText(rerr))
		} else if bytes.Contains(orig, []byte("VSCBOX_PASSWORD=")) {
			cleaned := linesWithout(envf, func(l string) bool {
				return strings.HasPrefix(l, "VSCBOX_PASSWORD=")
			})
			if werr := writeNew(envf, strings.NewReader(cleaned)); werr != nil {
				out.Warn("could not scrub VSCBOX_PASSWORD from " + envf + " — remove or re-run `vscbox up " + wsName + "`")
			}
		}
	}
	ovrf := wsDir + "/compose.override.yaml"
	if isRegular(ovrf) && !isSymlink(ovrf) {
		rerendered := false
		out.Quiet(func() {
			if b, err := a.fresh().loadWorkspaceAnyway(wsDir); err == nil {
				b = b.copy()
				b.own.CheckOnly = true // render structure without regenerating CA
				if err := b.renderOverride(wsDir, true); err == nil {
					rerendered = true
				}
			}
		})
		if !rerendered {
			if rerr := os.Remove(ovrf); rerr != nil && !os.IsNotExist(rerr) {
				out.Warn("could not scrub legacy " + ovrf + ": " + out.ErrText(rerr))
			}
		}
	}
}

// cleanupMigratedWorkspace deletes the migrated plaintext files, updates
// .applied if present so previously-applied running boxes do not spuriously
// show pending changes, and scrubs plaintext secrets out of any existing .env
// and compose.override.yaml.
func (a *app) cleanupMigratedWorkspace(pl *workspaceMigrationPlan, sf *vault.StoreFile) {
	if pl.hadPlainSecrets {
		removeFiles(pl.dir + "/.secrets")
	}
	if pl.hadPlainPass {
		removeFiles(pl.dir + "/.password")
	}
	if pl.hadPlainCA {
		removeFiles(pl.dir + "/.egress-ca.pem")
	}
	a.scrubLegacyGeneratedFiles(pl.dir, pl.name)
	// Keep .applied's recorded secrets/password versions aligned when they were
	// previously applied (i.e. password did not have a pending change).
	af := pl.dir + "/.applied"
	if isRegular(af) && !isSymlink(af) {
		var b strings.Builder
		for _, rec := range readFileLines(af) {
			f := strings.Split(rec, "\t")
			if fieldAt(f, 0) == "version" && fieldAt(f, 1) == "secrets" && pl.hadPlainSecrets {
				sv := "none"
				if s := sf.SecretsVersion(); s != "" {
					sv = shasumOf(s)
				}
				b.WriteString("version\tsecrets\t" + sv + "\n")
				continue
			}
			if fieldAt(f, 0) == "version" && fieldAt(f, 1) == "password" && pl.hadPlainPass && pl.appliedPassword == "" {
				pv := sf.PasswordVersion()
				if pv == "" {
					pv = "none"
				}
				b.WriteString("version\tpassword\t" + pv + "\n")
				continue
			}
			b.WriteString(rec + "\n")
		}
		_ = writeAtomic(af, b.String(), false)
	}
}

// ------------------------------------------------------------ vault commands ---

func (a *app) cmdVault(args []string) error {
	usage := "usage: vscbox vault <init|status|lock|passphrase|migrate|reset>"
	if len(args) == 0 {
		return out.UsageErr(usage)
	}
	switch args[0] {
	case "init":
		return a.cmdVaultInit(args[1:])
	case "status":
		return a.cmdVaultStatus(args[1:])
	case "lock":
		return a.cmdVaultLock(args[1:])
	case "passphrase":
		return a.cmdVaultPassphrase(args[1:])
	case "migrate":
		return a.cmdVaultMigrate(args[1:])
	case "reset":
		return a.cmdVaultReset(args[1:])
	default:
		return out.UsageErr("unknown vault subcommand: " + args[0] + "  (" + usage + ")")
	}
}

func (a *app) cmdVaultInit(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vault init")
	}
	if ok, err := a.vaultExists(); err != nil {
		return err
	} else if ok {
		return out.RefusedErr("vault already exists at " + vault.HeaderPath(a.env.VscboxHome) + " (use `vscbox vault status`, `passphrase`, `migrate`, or `reset`)")
	}
	var pass string
	var err error
	if a.own.Vault.passphraseFD >= 0 {
		pass, err = a.own.Vault.readPassFD()
		a.own.Vault.closeFD()
	} else {
		pass, err = a.promptNewPassphrase("Choose a vscbox vault passphrase (input is hidden): ", "Confirm vscbox vault passphrase: ")
	}
	if err != nil {
		return err
	}
	return a.initAndMigrateVault(pass)
}

// strayPlaintextFiles scans all workspaces and the default git key for any
// plaintext secret files left on disk.
func (a *app) strayPlaintextFiles() []string {
	var found []string
	g, err := a.loadGlobal()
	if err != nil {
		return nil
	}
	wsDir := g.cfg.WorkspacesDir
	if isDirectory(wsDir) && !isSymlink(wsDir) {
		for _, d := range entries(wsDir, "") {
			if isSymlink(d) || !isDirectory(d) {
				continue
			}
			if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
				continue
			}
			for _, name := range []string{".secrets", ".password", ".egress-ca.pem"} {
				p := d + "/" + name
				if isRegular(p) && !isSymlink(p) {
					found = append(found, p)
				}
			}
		}
	}
	defKey := a.defaultSSHKeyPath()
	if isRegular(defKey) && !isSymlink(defKey) {
		found = append(found, defKey)
	}
	sort.Strings(found)
	return found
}

// agentSocketPath is ~/.vscbox/ui/agent.sock (the web console unlock agent).
func (a *app) agentSocketPath() string {
	return filepath.Join(a.env.VscboxHome, "ui", "agent.sock")
}

// queryConsoleLock queries ~/.vscbox/ui/agent.sock if present, refusing
// symlinked or non-socket paths. Returns "unlocked", "locked", or "no-console".
func (a *app) queryConsoleLock() (string, error) {
	resp, reachable, err := a.probeConsoleStatus()
	if err != nil {
		return "", err
	}
	if !reachable {
		return "no-console", nil
	}
	if a.consoleStatusUnlocked(resp) {
		return "unlocked", nil
	}
	return "locked", nil
}

func (a *app) cmdVaultStatus(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vault status")
	}
	ok, err := a.vaultExists()
	if err != nil {
		return err
	}
	stray := a.strayPlaintextFiles()
	if !ok {
		if out.Porcelain {
			out.Rec("vault", "uninitialized", "-", "0", "locked")
			for _, p := range stray {
				out.Rec("plaintext", p)
			}
			return nil
		}
		out.Say("Vault: not initialized (run: " + out.CBld + "vscbox vault init" + out.CReset + ")")
		if len(stray) > 0 {
			out.Say("")
			out.Warn("Plaintext secret files that will be migrated on init:")
			for _, p := range stray {
				out.Say("  " + a.tildeHome(p))
			}
		}
		return nil
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return err
	}
	lockState, err := a.queryConsoleLock()
	if err != nil {
		return err
	}
	if out.Porcelain {
		out.Rec("vault", "initialized", vf.ID, strconv.Itoa(vf.KDF.Iterations), lockState)
		for _, p := range stray {
			out.Rec("plaintext", p)
		}
		return nil
	}
	out.Say("Vault: initialized (" + a.tildeHome(vault.HeaderPath(a.env.VscboxHome)) + ")")
	out.Say("  id          " + vf.ID)
	out.Say("  kdf         " + vf.KDF.Alg + " (" + strconv.Itoa(vf.KDF.Iterations) + " iterations)")
	switch lockState {
	case "unlocked":
		out.Say("  console     unlocked")
	case "locked":
		out.Say("  console     locked")
	default:
		out.Say("  console     not running (locked)")
	}
	if len(stray) > 0 {
		out.Say("")
		out.Warn("Plaintext secret files left behind (migrate with: vscbox vault migrate):")
		for _, p := range stray {
			out.Say("  " + a.tildeHome(p))
		}
	} else {
		out.Ok("no plaintext secret files left behind")
	}
	return nil
}

func (a *app) cmdVaultLock(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vault lock")
	}
	c, err := a.dialAgentSocket(agentStatusTimeout)
	if err != nil {
		return err
	}
	if c == nil {
		out.Say("No running web console to lock (CLI commands do not cache the vault key).")
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(agentLockTimeout))
	if _, err := c.Write([]byte("{\"action\":\"lock\"}\n")); err != nil {
		return out.FailErr("could not send lock request to console: " + out.ErrText(err))
	}
	line, err := readAgentLine(c, agentSmallReplyMax)
	if err != nil {
		return out.FailErr("console did not confirm vault lock: " + out.ErrText(err))
	}
	defer clear(line)
	var resp agentLockReply
	if err := json.Unmarshal(line, &resp); err != nil {
		return out.FailErr("console did not confirm vault lock: invalid JSON reply")
	}
	if !resp.OK || !resp.Locked {
		reason := strings.TrimSpace(resp.Reason)
		if reason == "" {
			reason = "unexpected reply"
		}
		return out.FailErr("console did not confirm vault lock: " + reason)
	}
	out.Ok("console vault locked")
	return nil
}

func (a *app) cmdVaultPassphrase(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vault passphrase")
	}
	if ok, err := a.vaultExists(); err != nil {
		return err
	} else if !ok {
		return out.NotFoundErr("vault is not initialized (run: vscbox vault init)")
	}
	var oldPass, newPass string
	var err error
	if a.own.Vault.passphraseFD >= 0 {
		defer a.own.Vault.closeFD()
		if oldPass, err = a.own.Vault.readPassFD(); err != nil {
			return err
		}
		if newPass, err = a.own.Vault.readPassFD(); err != nil {
			return err
		}
	} else {
		vf, err := a.vaultLoadHeader()
		if err != nil {
			return err
		}
		if oldPass, err = a.promptPassphrase("Current vscbox vault passphrase (input is hidden): "); err != nil {
			return err
		}
		// Verify the current passphrase BEFORE asking the user to type the new
		// passphrase twice.
		pk, err := a.unlockWithPassphrase(vf, oldPass)
		if err != nil {
			return err
		}
		pk.Close()
		if newPass, err = a.promptNewPassphrase("New vscbox vault passphrase (input is hidden): ", "Confirm new vscbox vault passphrase: "); err != nil {
			return err
		}
	}

	// Serialize concurrent passphrase changes / resets with the vault-wide lock
	// and reload vault.json under it so a racing caller cannot silently
	// overwrite a freshly rekeyed header.
	defer out.Scope()()
	if err := a.stmt(lock.Vault(a.env.VscboxHome, a.holder())); err != nil {
		return err
	}
	if ok, err := a.vaultExists(); err != nil {
		return err
	} else if !ok {
		return out.NotFoundErr("vault is not initialized (run: vscbox vault init)")
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return err
	}
	vf2, err := vf.Rekey(oldPass, newPass, 0)
	if err != nil {
		if errors.Is(err, vault.ErrPublicKeyTampered) {
			return out.RefusedErr("SECURITY ERROR: " + err.Error())
		}
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return out.RefusedErr("wrong vault passphrase")
		}
		return out.RefusedErr("could not update passphrase: " + err.Error())
	}
	if err := vault.SaveHeader(a.env.VscboxHome, vf2); err != nil {
		return out.FailErr("could not write vault header: " + err.Error())
	}
	warnWeakPassphrase(newPass)
	out.Ok("vault passphrase updated (sealed workspace values are untouched)")
	return nil
}

func (a *app) cmdVaultMigrate(args []string) error {
	usage := "usage: vscbox vault migrate [<name>] [--force]"
	name, force := "", false
	for _, arg := range args {
		switch {
		case arg == "--force":
			force = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	pub, err := a.vaultPublicKey()
	if err != nil {
		return err
	}
	g, err := a.loadGlobal()
	if err != nil {
		return err
	}

	var targets []struct{ name, dir string }
	if name != "" {
		p, err := a.requireWS(name)
		if err != nil {
			return err
		}
		targets = append(targets, struct{ name, dir string }{name, p})
	} else {
		wsDir := g.cfg.WorkspacesDir
		if isDirectory(wsDir) && !isSymlink(wsDir) {
			for _, d := range entries(wsDir, "") {
				if isSymlink(d) || !isDirectory(d) {
					continue
				}
				if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
					continue
				}
				n := basenameOf(d)
				if ws.ValidName(n) {
					targets = append(targets, struct{ name, dir string }{n, d})
				}
			}
		}
	}

	migrated := 0
	for _, w := range targets {
		if err := a.stmt(a.lockWorkspace(w.dir)); err != nil {
			return err
		}
		pl, err := a.planWorkspaceMigration(w.dir, w.name)
		if err != nil {
			return err
		}
		if !pl.hasAnything() {
			continue
		}
		sf, err := a.ensureWorkspaceStore(w.dir, w.name, pub)
		if err != nil {
			return err
		}
		if _, err := sealMigrationIntoStore(pub, sf, pl, force); err != nil {
			return err
		}
		if err := vault.SaveStore(vault.WorkspaceStorePath(w.dir), sf); err != nil {
			return out.FailErr("could not save " + vault.WorkspaceStorePath(w.dir) + ": " + err.Error())
		}
		a.cleanupMigratedWorkspace(pl, sf)
		out.Ok("migrated plaintext secrets in " + w.name + " into .vault")
		migrated++
	}

	if name == "" {
		defKey := a.defaultSSHKeyPath()
		if isSymlink(defKey) {
			return out.RefusedErr(defKey + " is a symlink; refusing to migrate through it")
		}
		if exists(defKey) {
			if !isRegular(defKey) {
				return out.RefusedErr(defKey + " is not a regular file")
			}
			b, err := os.ReadFile(defKey)
			if err != nil {
				sayFileErr("read", defKey, err)
				return exitOf(out.StatusErr(1))
			}
			defer clear(b)
			if len(b) == 0 {
				return out.RefusedErr(defKey + " is empty")
			}
			gs, err := a.loadGitKeyStore(pub.VaultID())
			if err != nil {
				return err
			}
			if gs == nil {
				gs = vault.NewStore(pub.VaultID(), vault.GlobalWorkspace)
			}
			if !force {
				if _, exists := gs.Get(vault.KindGitKey, vault.GitKeyRecordName); exists {
					return out.RefusedErr("git key already exists in vault (pass --force to overwrite)")
				}
			}
			rec, err := pub.Seal(vault.GlobalWorkspace, vault.KindGitKey, vault.GitKeyRecordName, b, vault.RecordMeta{})
			if err != nil {
				return out.FailErr("could not seal git key: " + err.Error())
			}
			gs.Set(rec)
			if err := vault.SaveStore(vault.GitKeyStorePath(a.env.VscboxHome), gs); err != nil {
				return out.FailErr("could not save git key store: " + err.Error())
			}
			removeFiles(defKey)
			out.Ok("migrated git key into " + vault.GitKeyStorePath(a.env.VscboxHome))
			migrated++
		}
	}
	if migrated == 0 {
		out.Say("No plaintext secret files to migrate.")
	}
	return nil
}

func (a *app) cmdVaultReset(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vault reset")
	}
	ok, err := a.vaultExists()
	if err != nil {
		return err
	}
	if !ok {
		return out.NotFoundErr("no vault found at " + vault.HeaderPath(a.env.VscboxHome))
	}
	g, err := a.loadGlobal()
	if err != nil {
		return err
	}
	out.Warn("This permanently deletes the vault (" + vault.Dir(a.env.VscboxHome) + ") and every workspace's .vault file.")
	out.Say("Afterwards:")
	out.Say("  - API tokens: re-enter them with `vscbox secret <workspace> <KEY>`")
	out.Say("  - editor passwords and egress CAs: regenerated on the next `vscbox up <workspace>`")
	out.Say("  - shared git key: regenerate with `vscbox key` and add the new public key to GitHub")
	out.Say("")
	out.Stdout.WriteString("Type RESET to confirm: ")
	if readAnswer() != "RESET" {
		return out.CancelledErr("Cancelled. Nothing was deleted.")
	}

	// Lock every workspace with a .vault file BEFORE deleting anything so a
	// busy workspace (exit 4) never leaves the reset half-applied.
	var toDelete []string
	wsDir := g.cfg.WorkspacesDir
	if isDirectory(wsDir) && !isSymlink(wsDir) {
		for _, d := range entries(wsDir, "") {
			if isSymlink(d) || !isDirectory(d) {
				continue
			}
			sp := vault.WorkspaceStorePath(d)
			if exists(sp) || isSymlink(sp) {
				if err := a.stmt(a.lockWorkspace(d)); err != nil {
					return err
				}
				toDelete = append(toDelete, sp)
			}
		}
	}
	for _, sp := range toDelete {
		removeFiles(sp)
	}
	if err := exitOf(removeTrees(vault.Dir(a.env.VscboxHome))); err != nil {
		return err
	}
	// Also remove the stale public key so `vscbox key` regenerates a matching pair.
	removeFiles(a.defaultSSHKeyPath() + ".pub")
	out.Ok("vault deleted. Run `vscbox vault init` (or any start command) to create a new one.")
	return nil
}

// newVaultRunNonce returns a fresh 16-hex-char per-run nonce for compose
// environment variables (VSCBOX_VAULT_<nonce>_<n>).
func newVaultRunNonce() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
