// Package uivault holds the unlocked vault private key in memory for vscbox-ui
// and performs least-privilege decryption of workspace bundles for delivery to
// vscbox over --vault-fd.
//
// Concurrency rules:
//   - Disk I/O (vault.json, .vault, git-key.vault) and PBKDF2 key derivation
//     ALWAYS happen outside h.mu so unlocking or slow I/O never stalls readers.
//   - In-memory decryption (PrivateKey.Open) ALWAYS happens under h.mu so
//     Lock() can never race with an active Open() or touch wiped key bytes.
package uivault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/cbegin/vscbox/internal/vault"
)

// MaxFailuresPerMin caps wrong-passphrase unlock attempts per rolling minute.
const MaxFailuresPerMin = 10

var (
	ErrLocked         = errors.New("vault is locked")
	ErrNotInitialized = errors.New("vault is not initialized")
	ErrRateLimited    = errors.New("too many wrong vault passphrases; wait a minute")
	ErrSessionEnded   = errors.New("session ended before unlock completed")
)

// BundleScope selects the minimum set of decrypted fields a single vscbox
// command needs, so a command never receives secrets outside its scope.
type BundleScope int

const (
	// ScopeFull includes current & applied password, all secrets, egress CA key,
	// and the shared git key (for up, reset, restart).
	ScopeFull BundleScope = iota
	// ScopePassword includes only current & applied password — no secrets, no
	// egress CA key, and no git key (for password).
	ScopePassword
	// ScopeSecretsOnly includes only secrets (optionally filtered to specific
	// keys) — no password, no egress CA key, and no git key (for verify and
	// secret copy).
	ScopeSecretsOnly
	// ScopeEgress includes only secrets and the egress CA key — no password and
	// no git key (for allow).
	ScopeEgress
)

// State is the non-secret status reported by the console API and dashboard.
type State struct {
	Initialized bool      `json:"initialized"`
	Unlocked    bool      `json:"unlocked"`
	VaultID     string    `json:"vaultId,omitempty"`
	Iterations  int       `json:"iterations,omitempty"`
	UnlockedAt  time.Time `json:"unlockedAt,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Holder owns the console's in-memory vault private key. It starts locked and
// wipes the key on Lock() or when the on-disk vault is deleted or replaced.
// OnLock, when set, is called outside h.mu whenever h.priv is wiped (or
// replaced by a different vault ID).
type Holder struct {
	VscboxHome string
	Now        func() time.Time
	OnLock     func()

	mu         sync.Mutex
	unlockMu   sync.Mutex // serializes UnlockIf PBKDF2 without blocking readers or Lock()
	priv       *vault.PrivateKey
	unlockedAt time.Time
	seq        int
	failures   []time.Time
}

// New returns a locked Holder backed by vscboxHome (~/.vscbox).
func New(vscboxHome string) *Holder {
	return &Holder{
		VscboxHome: vscboxHome,
		Now:        time.Now,
	}
}

func (h *Holder) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// State reads vault.json outside h.mu and reconciles it with the in-memory
// key: if the vault was deleted, corrupted, or replaced on disk, any stale
// in-memory key is wiped immediately.
func (h *Holder) State() State {
	vf, err := vault.LoadHeader(h.VscboxHome)
	if err != nil {
		h.Lock()
		if errors.Is(err, os.ErrNotExist) {
			return State{Initialized: false, Unlocked: false}
		}
		return State{Initialized: false, Unlocked: false, Error: err.Error()}
	}

	var onLock func()
	h.mu.Lock()
	if h.priv != nil && h.priv.VaultID() != vf.ID {
		// Vault was reset and re-initialized on disk; wipe the stale key.
		h.priv.Close()
		h.priv = nil
		h.unlockedAt = time.Time{}
		h.seq++
		onLock = h.OnLock
	}
	st := State{
		Initialized: true,
		Unlocked:    h.priv != nil,
		VaultID:     vf.ID,
		Iterations:  vf.KDF.Iterations,
	}
	if h.priv != nil {
		st.UnlockedAt = h.unlockedAt
	}
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}
	return st
}

// Unlock derives the KEK and opens the vault private key outside h.mu, then
// installs it in memory. Wrong passphrases are rate-limited; a tampered public
// key wipes any held key and is returned without masking.
func (h *Holder) Unlock(passphrase string) error {
	return h.UnlockIf(passphrase, nil)
}

// verifyUnderUnlockMu enforces the per-minute wrong-passphrase limit, loads
// vault.json, and unlocks the private key outside h.mu. Caller holds h.unlockMu.
func (h *Holder) verifyUnderUnlockMu(passphrase string) (*vault.PrivateKey, error) {
	if passphrase == "" {
		return nil, vault.ErrEmptyPassphrase
	}

	h.mu.Lock()
	limited := h.limitedLocked()
	h.mu.Unlock()
	if limited {
		return nil, ErrRateLimited
	}

	vf, err := vault.LoadHeader(h.VscboxHome)
	if err != nil {
		h.Lock()
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}

	// Reconcile stale in-memory key immediately if vault.json was replaced on
	// disk with a different vault ID (even if the passphrase check below fails).
	var onLock func()
	h.mu.Lock()
	if h.priv != nil && h.priv.VaultID() != vf.ID {
		h.priv.Close()
		h.priv = nil
		h.unlockedAt = time.Time{}
		h.seq++
		onLock = h.OnLock
	}
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}

	// PBKDF2 (~500ms) runs strictly outside h.mu.
	pk, err := vf.Unlock(passphrase)
	if err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			h.mu.Lock()
			h.failures = append(h.failures, h.now())
			h.mu.Unlock()
			return nil, err
		}
		if errors.Is(err, vault.ErrPublicKeyTampered) {
			h.Lock()
			return nil, err
		}
		return nil, err
	}
	return pk, nil
}

// VerifyPassphrase checks passphrase against the on-disk vault header without
// unlocking the console, sharing UnlockIf's mutex and per-minute wrong-passphrase
// rate limit. A tampered public key wipes any held key and is returned unmasked.
func (h *Holder) VerifyPassphrase(passphrase string) error {
	h.unlockMu.Lock()
	defer h.unlockMu.Unlock()

	pk, err := h.verifyUnderUnlockMu(passphrase)
	if err != nil {
		return err
	}
	pk.Close()

	h.mu.Lock()
	h.failures = nil
	h.mu.Unlock()
	return nil
}

// UnlockIf is Unlock, verifying keep() while holding h.mu immediately before
// installing the decrypted key in memory. If keep returns false (for example,
// the caller's session logged out or expired during PBKDF2), the derived key
// is wiped immediately and ErrSessionEnded is returned.
func (h *Holder) UnlockIf(passphrase string, keep func() bool) error {
	// Serialize PBKDF2 attempts so concurrent requests cannot bypass
	// MaxFailuresPerMin or saturate CPU, without holding h.mu across KDF/I/O.
	h.unlockMu.Lock()
	defer h.unlockMu.Unlock()

	pk, err := h.verifyUnderUnlockMu(passphrase)
	if err != nil {
		return err
	}

	var onLock func()
	h.mu.Lock()
	if keep != nil && !keep() {
		h.mu.Unlock()
		pk.Close()
		return ErrSessionEnded
	}
	if h.priv != nil {
		if h.priv.VaultID() != pk.VaultID() {
			onLock = h.OnLock
		}
		h.priv.Close()
	}
	h.priv = pk
	h.unlockedAt = h.now().UTC()
	h.failures = nil
	h.seq++
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}
	return nil
}

// limitedLocked prunes failure timestamps older than one minute and reports
// whether the per-minute wrong-passphrase cap has been reached. Caller holds h.mu.
func (h *Holder) limitedLocked() bool {
	cut := h.now().Add(-time.Minute)
	kept := h.failures[:0]
	for _, t := range h.failures {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	h.failures = kept
	return len(h.failures) >= MaxFailuresPerMin
}

// Lock wipes the in-memory private key. It is idempotent: calling Lock when
// already locked does nothing and does not advance Seq.
func (h *Holder) Lock() {
	h.mu.Lock()
	if h.priv == nil {
		h.mu.Unlock()
		return
	}
	h.priv.Close()
	h.priv = nil
	h.unlockedAt = time.Time{}
	h.seq++
	onLock := h.OnLock
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}
}

// lockIfVaultID wipes h.priv only if it still matches expectedID, so a stale
// caller cannot wipe a key installed by a concurrent Unlock for a newer vault.
func (h *Holder) lockIfVaultID(expectedID string) {
	h.mu.Lock()
	if h.priv == nil || h.priv.VaultID() != expectedID {
		h.mu.Unlock()
		return
	}
	h.priv.Close()
	h.priv = nil
	h.unlockedAt = time.Time{}
	h.seq++
	onLock := h.OnLock
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}
}

// Unlocked reports whether the vault private key is currently in memory.
func (h *Holder) Unlocked() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.priv != nil
}

// Seq advances whenever the lock state changes, for the console's SSE stream.
func (h *Holder) Seq() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seq
}

// rejectSymlinkDir refuses a workspace directory that is a symlink (matching
// vscbox's ws.RequireDir refusal). A missing directory is allowed through so
// vscbox itself emits the canonical "no such workspace" refusal.
func rejectSymlinkDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s %w", dir, vault.ErrSymlink)
	}
	return nil
}

// DecryptWorkspace reads <wsDir>/.vault (and git-key.vault for ScopeFull)
// outside h.mu, then decrypts only the fields required by scope under h.mu.
// For ScopeSecretsOnly, a non-empty keys slice restricts decryption to those
// secret names only.
func (h *Holder) DecryptWorkspace(wsName, wsDir string, scope BundleScope, keys []string) (*vault.Bundle, error) {
	switch scope {
	case ScopeFull, ScopePassword, ScopeSecretsOnly, ScopeEgress:
	default:
		return nil, fmt.Errorf("unknown bundle scope %d", scope)
	}
	if err := rejectSymlinkDir(wsDir); err != nil {
		return nil, err
	}

	h.mu.Lock()
	if h.priv == nil {
		h.mu.Unlock()
		return nil, ErrLocked
	}
	vaultID := h.priv.VaultID()
	h.mu.Unlock()

	vf, err := vault.LoadHeader(h.VscboxHome)
	if err != nil {
		h.lockIfVaultID(vaultID)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	if vf.ID != vaultID {
		h.lockIfVaultID(vaultID)
		return nil, ErrLocked
	}

	sf, err := vault.LoadStore(vault.WorkspaceStorePath(wsDir), wsName, vaultID)
	if err != nil {
		return nil, err
	}
	var gitStore *vault.StoreFile
	if scope == ScopeFull {
		gitStore, err = vault.LoadStore(vault.GitKeyStorePath(h.VscboxHome), vault.GlobalWorkspace, vaultID)
		if err != nil {
			return nil, err
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.priv == nil || h.priv.VaultID() != vaultID {
		return nil, ErrLocked
	}
	b, err := decryptStoreLocked(h.priv, wsName, sf, scope, keys)
	if err != nil {
		return nil, err
	}
	if scope == ScopeFull && gitStore != nil {
		gitKey, err := decryptGitKeyLocked(h.priv, gitStore)
		if err != nil {
			return nil, err
		}
		b.GitKey = gitKey
	}
	return b, nil
}

// DecryptWorkspaces builds a multi-workspace bundle (for `vscbox vm restart`),
// reading every workspace's .vault and git-key.vault outside h.mu and
// decrypting all of them under h.mu.
func (h *Holder) DecryptWorkspaces(wsDirs map[string]string) (*vault.Bundle, error) {
	h.mu.Lock()
	if h.priv == nil {
		h.mu.Unlock()
		return nil, ErrLocked
	}
	vaultID := h.priv.VaultID()
	h.mu.Unlock()

	vf, err := vault.LoadHeader(h.VscboxHome)
	if err != nil {
		h.lockIfVaultID(vaultID)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	if vf.ID != vaultID {
		h.lockIfVaultID(vaultID)
		return nil, ErrLocked
	}

	names := make([]string, 0, len(wsDirs))
	for name := range wsDirs {
		names = append(names, name)
	}
	sort.Strings(names)

	stores := make(map[string]*vault.StoreFile, len(names))
	for _, name := range names {
		if err := rejectSymlinkDir(wsDirs[name]); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		sf, err := vault.LoadStore(vault.WorkspaceStorePath(wsDirs[name]), name, vaultID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		stores[name] = sf
	}
	gitStore, err := vault.LoadStore(vault.GitKeyStorePath(h.VscboxHome), vault.GlobalWorkspace, vaultID)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.priv == nil || h.priv.VaultID() != vaultID {
		return nil, ErrLocked
	}

	out := &vault.Bundle{
		Workspaces: make(map[string]*vault.Bundle, len(names)),
	}
	for _, name := range names {
		sub, err := decryptStoreLocked(h.priv, name, stores[name], ScopeFull, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out.Workspaces[name] = sub
	}
	if gitStore != nil {
		gitKey, err := decryptGitKeyLocked(h.priv, gitStore)
		if err != nil {
			return nil, err
		}
		out.GitKey = gitKey
	}
	return out, nil
}

func decryptStoreLocked(pk *vault.PrivateKey, wsName string, sf *vault.StoreFile, scope BundleScope, keys []string) (*vault.Bundle, error) {
	b := &vault.Bundle{Workspace: wsName}
	if sf == nil {
		return b, nil
	}
	if sf.VaultID != pk.VaultID() || sf.Workspace != wsName {
		return nil, vault.ErrTampered
	}
	var wantKeys map[string]bool
	if scope == ScopeSecretsOnly && len(keys) > 0 {
		wantKeys = make(map[string]bool, len(keys))
		for _, k := range keys {
			wantKeys[k] = true
		}
	}
	for _, rec := range sf.Records {
		switch rec.Kind {
		case vault.KindSecret:
			if scope == ScopePassword {
				continue
			}
			if wantKeys != nil && !wantKeys[rec.Name] {
				continue
			}
			pt, err := pk.Open(wsName, rec.Kind, rec.Name, rec)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.Name, err)
			}
			if b.Secrets == nil {
				b.Secrets = map[string]string{}
			}
			b.Secrets[rec.Name] = string(pt)
			clear(pt)
		case vault.KindPassword:
			if scope != ScopeFull && scope != ScopePassword {
				continue
			}
			if rec.Name != vault.PasswordCurrent && rec.Name != vault.PasswordApplied {
				continue
			}
			pt, err := pk.Open(wsName, rec.Kind, rec.Name, rec)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.Name, err)
			}
			val := string(pt)
			clear(pt)
			if rec.Name == vault.PasswordCurrent {
				b.Password = val
			} else {
				b.AppliedPassword = val
			}
		case vault.KindEgressCA:
			if scope != ScopeFull && scope != ScopeEgress {
				continue
			}
			if rec.Name != vault.EgressCAKeyName {
				continue
			}
			pt, err := pk.Open(wsName, rec.Kind, rec.Name, rec)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.Name, err)
			}
			b.EgressCAKey = string(pt)
			clear(pt)
		}
	}
	return b, nil
}

func decryptGitKeyLocked(pk *vault.PrivateKey, gitStore *vault.StoreFile) (string, error) {
	if gitStore.VaultID != pk.VaultID() || gitStore.Workspace != vault.GlobalWorkspace {
		return "", vault.ErrTampered
	}
	rec, ok := gitStore.Get(vault.KindGitKey, vault.GitKeyRecordName)
	if !ok {
		return "", nil
	}
	pt, err := pk.Open(vault.GlobalWorkspace, vault.KindGitKey, vault.GitKeyRecordName, rec)
	if err != nil {
		return "", fmt.Errorf("git-key: %w", err)
	}
	val := string(pt)
	clear(pt)
	return val, nil
}

// EncodeBundle marshals b as JSON for delivery to vscbox over --vault-fd.
// Callers should clear the returned byte slice after writing it to the pipe.
func EncodeBundle(b *vault.Bundle) ([]byte, error) {
	if b == nil {
		return nil, vault.ErrInvalidFormat
	}
	return json.Marshal(b)
}
