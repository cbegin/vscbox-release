package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"

	"github.com/cbegin/vscbox/internal/paths"
)

// Standard filenames under VSCBOX_HOME/vault and each workspace folder.
const (
	VaultDirName     = "vault"
	VaultFileName    = "vault.json"
	GitKeyStoreName  = "git-key.vault"
	WorkspaceFile    = ".vault"
	PasswordCurrent  = "current"
	PasswordApplied  = "applied"
	EgressCAKeyName  = "key"
	GitKeyRecordName = "id_ed25519"
)

// Dir returns <vscboxHome>/vault.
func Dir(vscboxHome string) string { return filepath.Join(vscboxHome, VaultDirName) }

// HeaderPath returns <vscboxHome>/vault/vault.json.
func HeaderPath(vscboxHome string) string { return filepath.Join(Dir(vscboxHome), VaultFileName) }

// GitKeyStorePath returns <vscboxHome>/vault/git-key.vault.
func GitKeyStorePath(vscboxHome string) string {
	return filepath.Join(Dir(vscboxHome), GitKeyStoreName)
}

// WorkspaceStorePath returns <wsDir>/.vault.
func WorkspaceStorePath(wsDir string) string { return filepath.Join(wsDir, WorkspaceFile) }

// Exists reports whether vault.json exists at vscboxHome (without following a
// symlink). Returns ErrSymlink if vault/ or vault.json is a symlink.
func Exists(vscboxHome string) (bool, error) {
	d := Dir(vscboxHome)
	st, err := os.Lstat(d)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%s %w", d, ErrSymlink)
	}
	if !st.IsDir() {
		return false, fmt.Errorf("%s is not a directory", d)
	}
	p := HeaderPath(vscboxHome)
	fst, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if fst.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%s %w", p, ErrSymlink)
	}
	if !fst.Mode().IsRegular() {
		return false, fmt.Errorf("%s %w", p, ErrNotRegular)
	}
	return true, nil
}

// StoreFile is the on-disk JSON layout for <ws>/.vault and git-key.vault.
type StoreFile struct {
	Version   int      `json:"version"`
	VaultID   string   `json:"vault_id"`
	Workspace string   `json:"workspace"`
	Records   []Record `json:"records"`
}

// NewStore creates an empty StoreFile bound to vaultID and workspace.
func NewStore(vaultID, workspace string) *StoreFile {
	return &StoreFile{
		Version:   FormatVersion,
		VaultID:   vaultID,
		Workspace: workspace,
		Records:   []Record{},
	}
}

// Get returns the record for (kind, name), if present.
func (s *StoreFile) Get(kind, name string) (Record, bool) {
	if s == nil {
		return Record{}, false
	}
	for _, r := range s.Records {
		if r.Kind == kind && r.Name == name {
			return r, true
		}
	}
	return Record{}, false
}

// Set inserts or replaces the record for (rec.Kind, rec.Name), keeping Records
// sorted by (Kind, Name).
func (s *StoreFile) Set(rec Record) {
	for i := range s.Records {
		if s.Records[i].Kind == rec.Kind && s.Records[i].Name == rec.Name {
			s.Records[i] = rec
			return
		}
	}
	s.Records = append(s.Records, rec)
	sort.Slice(s.Records, func(i, j int) bool {
		if s.Records[i].Kind != s.Records[j].Kind {
			return s.Records[i].Kind < s.Records[j].Kind
		}
		return s.Records[i].Name < s.Records[j].Name
	})
}

// Delete removes the record for (kind, name) and reports whether one existed.
func (s *StoreFile) Delete(kind, name string) bool {
	if s == nil {
		return false
	}
	for i := range s.Records {
		if s.Records[i].Kind == kind && s.Records[i].Name == name {
			s.Records = append(s.Records[:i], s.Records[i+1:]...)
			return true
		}
	}
	return false
}

// SecretKeys returns all KindSecret record names in deterministic order.
func (s *StoreFile) SecretKeys() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, r := range s.Records {
		if r.Kind == KindSecret {
			out = append(out, r.Name)
		}
	}
	return out
}

// SecretsVersion returns a combined version string covering all secret records
// (names + random record versions, never plaintext) so .applied detects any
// secret addition, removal, or value replacement while locked.
func (s *StoreFile) SecretsVersion() string {
	if s == nil {
		return ""
	}
	var buf bytes.Buffer
	for _, r := range s.Records {
		if r.Kind == KindSecret {
			buf.WriteString(r.Name)
			buf.WriteByte('=')
			buf.WriteString(r.Version)
			buf.WriteByte('\n')
		}
	}
	return buf.String()
}

// PasswordVersion returns the random Version of the current password record,
// or "" if none is stored.
func (s *StoreFile) PasswordVersion() string {
	r, ok := s.Get(KindPassword, PasswordCurrent)
	if !ok {
		return ""
	}
	return r.Version
}

// LoadHeader reads and parses <vscboxHome>/vault/vault.json without following
// symlinks.
func LoadHeader(vscboxHome string) (*VaultFile, error) {
	data, err := readNoFollow(HeaderPath(vscboxHome))
	if err != nil {
		return nil, err
	}
	var vf VaultFile
	if err := json.Unmarshal(data, &vf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	if _, err := vf.PublicKeyOf(); err != nil {
		return nil, err
	}
	return &vf, nil
}

// SaveHeader atomically writes vf to <vscboxHome>/vault/vault.json (mode 0600,
// directory 0700), never following symlinks.
func SaveHeader(vscboxHome string, vf *VaultFile) error {
	data, err := marshalPretty(vf)
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(vscboxHome, VaultDirName); err != nil {
		return err
	}
	return writeAtomicNoFollow(Dir(vscboxHome), VaultFileName, data)
}

// LoadStore reads a StoreFile from path without following symlinks.
// Returns (nil, nil) if the file does not exist.
// Validates Version and Workspace match expectedWorkspace (and VaultID if non-empty).
func LoadStore(path, expectedWorkspace, expectedVaultID string) (*StoreFile, error) {
	data, err := readNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var sf StoreFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	if sf.Version != FormatVersion || sf.VaultID == "" || sf.Workspace == "" {
		return nil, ErrInvalidFormat
	}
	if expectedWorkspace != "" && sf.Workspace != expectedWorkspace {
		return nil, ErrTampered
	}
	if expectedVaultID != "" && sf.VaultID != expectedVaultID {
		return nil, ErrTampered
	}
	seen := make(map[string]bool, len(sf.Records))
	for _, r := range sf.Records {
		if r.Kind == "" || r.Name == "" {
			return nil, ErrInvalidFormat
		}
		key := r.Kind + "\x00" + r.Name
		if seen[key] {
			return nil, fmt.Errorf("%w: duplicate record %s/%s", ErrInvalidFormat, r.Kind, r.Name)
		}
		seen[key] = true
	}
	return &sf, nil
}

// SaveStore atomically writes sf to path (mode 0600), never following symlinks.
func SaveStore(path string, sf *StoreFile) error {
	data, err := marshalPretty(sf)
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(filepath.Dir(path), filepath.Base(path), data)
}

// StagedFile holds a temporary file staged in the same directory as its target
// for atomic multi-file commit (used by vault init so a failure partway leaves
// all plaintext files intact and no vault).
type StagedFile struct {
	dir     string
	tmpName string
	dstName string
}

// Stage writes data into a new mode-0600 temp file beside targetPath without
// following symlinks. Call Commit() to rename into place or Abort() to clean up.
func Stage(targetPath string, data []byte) (*StagedFile, error) {
	dir := filepath.Dir(targetPath)
	dst := filepath.Base(targetPath)
	rnd, err := randBytes(8)
	if err != nil {
		return nil, err
	}
	tmp := "." + dst + ".vscbox-stage." + strconv.Itoa(os.Getpid()) + "." + hex.EncodeToString(rnd)

	root, err := openDirStrict(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if st, err := root.Lstat(dst); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s %w", targetPath, ErrSymlink)
		}
		if st.IsDir() {
			return nil, fmt.Errorf("%s is a directory", targetPath)
		}
	}
	if err := writeExclIn(root, filepath.Join(dir, tmp), tmp, data); err != nil {
		return nil, err
	}
	return &StagedFile{dir: dir, tmpName: tmp, dstName: dst}, nil
}

// Commit atomically renames the staged file to its final destination and
// fsyncs the containing directory.
func (s *StagedFile) Commit() error {
	root, err := openDirStrict(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Rename(s.tmpName, s.dstName); err != nil {
		_ = root.Remove(s.tmpName)
		return err
	}
	s.tmpName = ""
	_ = syncDir(root)
	return nil
}

// CommitExclusive links the staged file into place only if the destination does
// not already exist (failing atomically with os.ErrExist if another process
// raced to create it), removes the temp name, and fsyncs the directory.
func (s *StagedFile) CommitExclusive() error {
	root, err := openDirStrict(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Link(s.tmpName, s.dstName); err != nil {
		_ = root.Remove(s.tmpName)
		s.tmpName = ""
		return err
	}
	_ = root.Remove(s.tmpName)
	s.tmpName = ""
	_ = syncDir(root)
	return nil
}

func syncDir(root *os.Root) error {
	df, err := root.Open(".")
	if err != nil {
		return err
	}
	defer df.Close()
	return df.Sync()
}

// Abort removes the staged temp file if it has not been committed.
func (s *StagedFile) Abort() {
	if s == nil || s.tmpName == "" {
		return
	}
	if root, err := openDirStrict(s.dir); err == nil {
		_ = root.Remove(s.tmpName)
		root.Close()
	}
	s.tmpName = ""
}

// StageHeader stages vault.json under <vscboxHome>/vault/ (creating the 0700
// directory if needed).
func StageHeader(vscboxHome string, vf *VaultFile) (*StagedFile, error) {
	data, err := marshalPretty(vf)
	if err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(vscboxHome, VaultDirName); err != nil {
		return nil, err
	}
	return Stage(HeaderPath(vscboxHome), data)
}

// StageStore stages a StoreFile beside targetPath.
func StageStore(targetPath string, sf *StoreFile) (*StagedFile, error) {
	data, err := marshalPretty(sf)
	if err != nil {
		return nil, err
	}
	return Stage(targetPath, data)
}

// Bundle holds decrypted values for one workspace (plus optional shared git
// key), or a map of workspaces for `vm restart`. vscbox-ui constructs a Bundle
// in memory and hands it to vscbox over an inherited pipe FD (--vault-fd).
type Bundle struct {
	Workspace       string             `json:"workspace,omitempty"`
	Secrets         map[string]string  `json:"secrets,omitempty"`
	Password        string             `json:"password,omitempty"`
	AppliedPassword string             `json:"applied_password,omitempty"`
	EgressCAKey     string             `json:"egress_ca_key,omitempty"`
	GitKey          string             `json:"git_key,omitempty"`
	Workspaces      map[string]*Bundle `json:"workspaces,omitempty"`
}

// ReadBundle decodes a Bundle from r (capped to 4 MiB).
func ReadBundle(r io.Reader) (*Bundle, error) {
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	return &b, nil
}

// DecryptWorkspace opens every record in sf using pk and returns a Bundle for
// workspace. gitStore (optional) adds the shared git key if present.
func DecryptWorkspace(pk *PrivateKey, workspace string, sf *StoreFile, gitStore *StoreFile) (*Bundle, error) {
	if pk == nil {
		return nil, ErrClosed
	}
	b := &Bundle{
		Workspace: workspace,
		Secrets:   map[string]string{},
	}
	if sf != nil {
		if sf.VaultID != pk.VaultID() || sf.Workspace != workspace {
			return nil, ErrTampered
		}
		for _, rec := range sf.Records {
			pt, err := pk.Open(workspace, rec.Kind, rec.Name, rec)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.Name, err)
			}
			val := string(pt)
			clear(pt)
			switch rec.Kind {
			case KindSecret:
				b.Secrets[rec.Name] = val
			case KindPassword:
				switch rec.Name {
				case PasswordCurrent:
					b.Password = val
				case PasswordApplied:
					b.AppliedPassword = val
				}
			case KindEgressCA:
				if rec.Name == EgressCAKeyName {
					b.EgressCAKey = val
				}
			}
		}
	}
	if gitStore != nil {
		if rec, ok := gitStore.Get(KindGitKey, GitKeyRecordName); ok {
			pt, err := pk.Open(GlobalWorkspace, KindGitKey, GitKeyRecordName, rec)
			if err != nil {
				return nil, fmt.Errorf("git-key: %w", err)
			}
			b.GitKey = string(pt)
			clear(pt)
		}
	}
	return b, nil
}

func marshalPretty(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func openDirStrict(dir string) (*os.Root, error) {
	r, err := paths.OpenDirNoFollow(dir)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return nil, fmt.Errorf("%s %w", dir, ErrSymlink)
		}
		return nil, err
	}
	return r, nil
}

func ensurePrivateDir(parent, name string) error {
	if st, err := os.Lstat(parent); err != nil {
		if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
				return mkErr
			}
		} else {
			return err
		}
	} else if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s %w", parent, ErrSymlink)
	}
	pRoot, err := openDirStrict(parent)
	if err != nil {
		return err
	}
	defer pRoot.Close()
	sub, err := paths.EnsureSubdirNoFollow(pRoot, name, 0o700)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return fmt.Errorf("%s %w", filepath.Join(parent, name), ErrSymlink)
		}
		return err
	}
	defer sub.Close()
	dirFD, err := sub.Open(".")
	if err != nil {
		return err
	}
	defer dirFD.Close()
	return dirFD.Chmod(0o700)
}

func readNoFollow(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	root, err := openDirStrict(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s %w", path, ErrSymlink)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %w", path, ErrNotRegular)
	}
	fh, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s %w", path, ErrSymlink)
		}
		return nil, err
	}
	defer fh.Close()
	fst, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if !fst.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %w", path, ErrNotRegular)
	}
	return io.ReadAll(fh)
}

func writeExclIn(root *os.Root, fullPath, base string, data []byte) error {
	fh, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(data); err != nil {
		fh.Close()
		_ = root.Remove(base)
		return err
	}
	if err := fh.Chmod(0o600); err != nil {
		fh.Close()
		_ = root.Remove(base)
		return err
	}
	if err := fh.Sync(); err != nil {
		fh.Close()
		_ = root.Remove(base)
		return err
	}
	if err := fh.Close(); err != nil {
		_ = root.Remove(base)
		return err
	}
	return nil
}

func writeAtomicNoFollow(dir, base string, data []byte) error {
	st, err := Stage(filepath.Join(dir, base), data)
	if err != nil {
		return err
	}
	return st.Commit()
}
