// Package vault implements VSCBox's passphrase-rooted secrets vault. Both
// vscbox and vscbox-ui import this package directly so there is one
// implementation of the format and crypto.
//
// Design:
//   - The root of the vault is a passphrase, never stored. A random 32-byte
//     salt and a machine-calibrated PBKDF2-SHA256 iteration count (~0.5 s at
//     init, floored at MinPBKDF2Iterations) derive a 32-byte KEK.
//   - The vault holds an X25519 key pair. The private key (and a copy of its
//     public key) is sealed under the KEK with AES-256-GCM. The public key is
//     also stored in the clear so writes need no unlock; every unlock compares
//     the cleartext public key against both the sealed copy and the public key
//     derived from the private key, refusing with ErrPublicKeyTampered on any
//     mismatch.
//   - Each value is sealed to the vault's public key with a fresh ephemeral
//     X25519 key pair, HKDF-SHA256 (binding both public keys and the AAD), and
//     AES-256-GCM. The AAD binds (vault_id, workspace, kind, name), so a
//     ciphertext copied to another workspace, kind or key fails to open.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	FormatVersion = 1

	// GlobalWorkspace is the AAD workspace scope for install-wide secrets
	// (the shared git key). Leading '_' is forbidden by ws.ValidName, so it
	// can never collide with a real workspace name.
	GlobalWorkspace = "_global"

	KindSecret   = "secret"
	KindPassword = "password"
	KindEgressCA = "egress-ca"
	KindGitKey   = "git-key"

	// MinPBKDF2Iterations is the production floor for PBKDF2-HMAC-SHA256
	// calibration (OWASP recommendation).
	MinPBKDF2Iterations = 600_000
	MaxPBKDF2Iterations = 5_000_000
	TargetKDFDuration   = 500 * time.Millisecond

	kdfAlgPBKDF2SHA256 = "pbkdf2-sha256"
	aadDomain          = "vscbox-vault-v1"
	saltBytes          = 32
	keyBytes           = 32
	nonceBytes         = 12
	idBytes            = 16
	versionBytes       = 16
)

var (
	ErrWrongPassphrase   = errors.New("wrong vault passphrase")
	ErrPublicKeyTampered = errors.New("vault public key mismatch: the public key in vault.json does not match the sealed copy and may have been replaced")
	ErrTampered          = errors.New("vault record failed authentication (tampered or moved to another workspace/key)")
	ErrInvalidFormat     = errors.New("invalid vault file format")
	ErrClosed            = errors.New("vault private key has been wiped")
	ErrEmptyPassphrase   = errors.New("passphrase must not be empty")
	ErrSymlink           = errors.New("is a symlink")
	ErrNotRegular        = errors.New("is not a regular file")
)

// KDFParams records how the KEK is derived from the passphrase.
type KDFParams struct {
	Alg        string `json:"alg"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
}

// SealedBox is an AES-256-GCM ciphertext with its 12-byte nonce.
type SealedBox struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// VaultFile is the on-disk representation of ~/.vscbox/vault/vault.json.
type VaultFile struct {
	Version          int       `json:"version"`
	ID               string    `json:"id"`
	KDF              KDFParams `json:"kdf"`
	PublicKey        string    `json:"public_key"`
	SealedPrivateKey SealedBox `json:"sealed_private_key"`
}

// PublicKey is the non-secret handle used to seal new values without unlocking.
type PublicKey struct {
	vaultID string
	key     *ecdh.PublicKey
	raw     []byte
}

// VaultID returns the vault's random identifier.
func (p *PublicKey) VaultID() string { return p.vaultID }

// Bytes returns a copy of the 32-byte raw X25519 public key.
func (p *PublicKey) Bytes() []byte {
	out := make([]byte, len(p.raw))
	copy(out, p.raw)
	return out
}

// PrivateKey is an unlocked vault private key held in memory only.
// Call Close() as soon as decryption is done to wipe the key material.
type PrivateKey struct {
	vaultID string
	raw     []byte // 32-byte X25519 scalar; zeroed by Close()
	pub     []byte // 32-byte X25519 public key
	closed  bool
}

// VaultID returns the vault's identifier.
func (k *PrivateKey) VaultID() string { return k.vaultID }

// PublicKey returns the corresponding public key handle for sealing.
func (k *PrivateKey) PublicKey() (*PublicKey, error) {
	if k == nil || k.closed {
		return nil, ErrClosed
	}
	pub, err := ecdh.X25519().NewPublicKey(k.pub)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, len(k.pub))
	copy(raw, k.pub)
	return &PublicKey{vaultID: k.vaultID, key: pub, raw: raw}, nil
}

// Close wipes the private key bytes in memory and marks the key unusable.
func (k *PrivateKey) Close() {
	if k == nil {
		return
	}
	clear(k.raw)
	k.raw = nil
	clear(k.pub)
	k.pub = nil
	k.closed = true
}

// CalibrateIterations measures PBKDF2-SHA256 on this machine and returns an
// iteration count targeting ~TargetKDFDuration, clamped to
// [MinPBKDF2Iterations, MaxPBKDF2Iterations].
func CalibrateIterations() int {
	const sample = 100_000
	salt := make([]byte, saltBytes)
	start := time.Now()
	k, err := pbkdf2.Key(sha256.New, "calibration-probe", salt, sample, keyBytes)
	elapsed := time.Since(start)
	clear(k)
	if err != nil || elapsed <= 0 {
		return MinPBKDF2Iterations
	}
	scaled := int(float64(sample) * float64(TargetKDFDuration) / float64(elapsed))
	// Round to nearest 10,000 for readable metadata.
	scaled = ((scaled + 5_000) / 10_000) * 10_000
	if scaled < MinPBKDF2Iterations {
		return MinPBKDF2Iterations
	}
	if scaled > MaxPBKDF2Iterations {
		return MaxPBKDF2Iterations
	}
	return scaled
}

// Create generates a new vault encrypted under passphrase with calibrated KDF
// iterations. It returns the serializable VaultFile and the unlocked
// PrivateKey (caller must Close() it).
func Create(passphrase string) (*VaultFile, *PrivateKey, error) {
	return CreateWithIterations(passphrase, CalibrateIterations())
}

// CreateWithIterations creates a new vault with an explicit iteration count.
// Production callers use Create; tests may pass a smaller count for speed.
func CreateWithIterations(passphrase string, iterations int) (*VaultFile, *PrivateKey, error) {
	if passphrase == "" {
		return nil, nil, ErrEmptyPassphrase
	}
	if iterations < 1 {
		return nil, nil, fmt.Errorf("%w: iterations must be positive", ErrInvalidFormat)
	}
	idRaw, err := randBytes(idBytes)
	if err != nil {
		return nil, nil, err
	}
	vaultID := hex.EncodeToString(idRaw)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privBytes := priv.Bytes()
	pubBytes := priv.PublicKey().Bytes()

	vf, err := sealVaultFile(vaultID, privBytes, pubBytes, passphrase, iterations)
	if err != nil {
		clear(privBytes)
		return nil, nil, err
	}
	pk := &PrivateKey{
		vaultID: vaultID,
		raw:     privBytes,
		pub:     pubBytes,
	}
	return vf, pk, nil
}

// sealVaultFile seals privBytes || pubBytes under a freshly salted KEK.
func sealVaultFile(vaultID string, privBytes, pubBytes []byte, passphrase string, iterations int) (*VaultFile, error) {
	salt, err := randBytes(saltBytes)
	if err != nil {
		return nil, err
	}
	kek, err := pbkdf2.Key(sha256.New, passphrase, salt, iterations, keyBytes)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	payload := make([]byte, len(privBytes)+len(pubBytes))
	copy(payload, privBytes)
	copy(payload[len(privBytes):], pubBytes)
	defer clear(payload)

	nonce, ct, err := gcmSeal(kek, payload, privAAD(vaultID))
	if err != nil {
		return nil, err
	}
	return &VaultFile{
		Version: FormatVersion,
		ID:      vaultID,
		KDF: KDFParams{
			Alg:        kdfAlgPBKDF2SHA256,
			Salt:       b64Enc(salt),
			Iterations: iterations,
		},
		PublicKey: b64Enc(pubBytes),
		SealedPrivateKey: SealedBox{
			Nonce:      b64Enc(nonce),
			Ciphertext: b64Enc(ct),
		},
	}, nil
}

// PublicKeyOf validates vf's header and returns its cleartext PublicKey handle.
func (vf *VaultFile) PublicKeyOf() (*PublicKey, error) {
	if vf == nil || vf.Version != FormatVersion || vf.ID == "" {
		return nil, ErrInvalidFormat
	}
	raw, err := b64Dec(vf.PublicKey)
	if err != nil || len(raw) != keyBytes {
		return nil, fmt.Errorf("%w: invalid public key", ErrInvalidFormat)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	return &PublicKey{vaultID: vf.ID, key: pub, raw: raw}, nil
}

// Unlock derives the KEK from passphrase, authenticates and opens the sealed
// private key, and verifies that the cleartext public_key in vf matches both
// the sealed copy and the key derived from the private key.
func (vf *VaultFile) Unlock(passphrase string) (*PrivateKey, error) {
	if vf == nil || vf.Version != FormatVersion || vf.ID == "" {
		return nil, ErrInvalidFormat
	}
	if vf.KDF.Alg != kdfAlgPBKDF2SHA256 || vf.KDF.Iterations < 1 || vf.KDF.Iterations > MaxPBKDF2Iterations*4 {
		return nil, fmt.Errorf("%w: unsupported KDF %q or iterations %d", ErrInvalidFormat, vf.KDF.Alg, vf.KDF.Iterations)
	}
	salt, err := b64Dec(vf.KDF.Salt)
	if err != nil || len(salt) < 16 {
		return nil, fmt.Errorf("%w: invalid KDF salt", ErrInvalidFormat)
	}
	clearPub, err := b64Dec(vf.PublicKey)
	if err != nil || len(clearPub) != keyBytes {
		return nil, fmt.Errorf("%w: invalid public key", ErrInvalidFormat)
	}
	nonce, err := b64Dec(vf.SealedPrivateKey.Nonce)
	if err != nil || len(nonce) != nonceBytes {
		return nil, fmt.Errorf("%w: invalid private key nonce", ErrInvalidFormat)
	}
	ct, err := b64Dec(vf.SealedPrivateKey.Ciphertext)
	if err != nil || len(ct) == 0 {
		return nil, fmt.Errorf("%w: invalid private key ciphertext", ErrInvalidFormat)
	}

	kek, err := pbkdf2.Key(sha256.New, passphrase, salt, vf.KDF.Iterations, keyBytes)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	pt, err := gcmOpen(kek, nonce, ct, privAAD(vf.ID))
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer clear(pt)

	if len(pt) != keyBytes*2 {
		return nil, ErrInvalidFormat
	}
	privRaw := make([]byte, keyBytes)
	copy(privRaw, pt[:keyBytes])
	sealedPub := pt[keyBytes:]

	priv, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		clear(privRaw)
		return nil, ErrInvalidFormat
	}
	derivedPub := priv.PublicKey().Bytes()

	// Compare both: the cleartext public key must match the sealed copy AND
	// the public key derived from the private key. A mismatch after KEK GCM
	// succeeded means the passphrase was right but vault.json's public_key was
	// altered (e.g. swapped by a local attacker to capture future writes).
	if subtle.ConstantTimeCompare(derivedPub, sealedPub) != 1 ||
		subtle.ConstantTimeCompare(clearPub, sealedPub) != 1 {
		clear(privRaw)
		return nil, ErrPublicKeyTampered
	}
	pubCopy := make([]byte, keyBytes)
	copy(pubCopy, derivedPub)
	return &PrivateKey{
		vaultID: vf.ID,
		raw:     privRaw,
		pub:     pubCopy,
	}, nil
}

// Rekey re-seals the private key in vf under newPassphrase with a fresh salt
// and the specified iteration count (or vf.KDF.Iterations if iterations <= 0).
// Sealed records in workspaces are untouched because the X25519 key pair does
// not change.
func (vf *VaultFile) Rekey(oldPassphrase, newPassphrase string, iterations int) (*VaultFile, error) {
	if newPassphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	pk, err := vf.Unlock(oldPassphrase)
	if err != nil {
		return nil, err
	}
	defer pk.Close()
	if iterations <= 0 {
		iterations = vf.KDF.Iterations
	}
	return sealVaultFile(pk.vaultID, pk.raw, pk.pub, newPassphrase, iterations)
}

// RecordMeta holds the non-secret fields stored beside a sealed record so
// commands that run locked (list, status, where, check, mode switch, locked
// verify) can inspect metadata without decrypting.
type RecordMeta struct {
	ProxyOK     bool
	Placeholder string
	CertPEM     string
	Domains     []string
}

// Record is one sealed value in a workspace or global store file.
type Record struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Ephemeral  string `json:"ephemeral_public_key"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`

	ProxyOK     bool     `json:"proxy_ok,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	CertPEM     string   `json:"cert_pem,omitempty"`
	Domains     []string `json:"domains,omitempty"`
}

// Seal encrypts plaintext to p's public key, bound by AAD to
// (p.VaultID(), workspace, kind, name). Writes need only the public key.
func (p *PublicKey) Seal(workspace, kind, name string, plaintext []byte, meta RecordMeta) (Record, error) {
	if p == nil || p.key == nil || p.vaultID == "" {
		return Record{}, ErrInvalidFormat
	}
	if workspace == "" || kind == "" || name == "" {
		return Record{}, fmt.Errorf("%w: workspace, kind and name are required", ErrInvalidFormat)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Record{}, err
	}
	shared, err := eph.ECDH(p.key)
	if err != nil {
		return Record{}, err
	}
	defer clear(shared)

	verRaw, err := randBytes(versionBytes)
	if err != nil {
		return Record{}, err
	}
	version := hex.EncodeToString(verRaw)
	var domains []string
	if len(meta.Domains) > 0 {
		domains = append([]string(nil), meta.Domains...)
	}
	normMeta := RecordMeta{
		ProxyOK:     meta.ProxyOK,
		Placeholder: meta.Placeholder,
		CertPEM:     meta.CertPEM,
		Domains:     domains,
	}

	aad := recordAAD(p.vaultID, workspace, kind, name, version, normMeta)
	ephPub := eph.PublicKey().Bytes()
	symKey, err := deriveRecordKey(shared, ephPub, p.raw, aad)
	if err != nil {
		return Record{}, err
	}
	defer clear(symKey)

	nonce, ct, err := gcmSeal(symKey, plaintext, aad)
	if err != nil {
		return Record{}, err
	}
	return Record{
		Kind:        kind,
		Name:        name,
		Version:     version,
		Ephemeral:   b64Enc(ephPub),
		Nonce:       b64Enc(nonce),
		Ciphertext:  b64Enc(ct),
		ProxyOK:     normMeta.ProxyOK,
		Placeholder: normMeta.Placeholder,
		CertPEM:     normMeta.CertPEM,
		Domains:     normMeta.Domains,
	}, nil
}

// Open decrypts rec using k, verifying that rec belongs to k's vault and to
// (workspace, kind, name).
func (k *PrivateKey) Open(workspace, kind, name string, rec Record) ([]byte, error) {
	if k == nil || k.closed {
		return nil, ErrClosed
	}
	if rec.Kind != kind || rec.Name != name {
		return nil, ErrTampered
	}
	ephBytes, err := b64Dec(rec.Ephemeral)
	if err != nil || len(ephBytes) != keyBytes {
		return nil, ErrTampered
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephBytes)
	if err != nil {
		return nil, ErrTampered
	}
	nonce, err := b64Dec(rec.Nonce)
	if err != nil || len(nonce) != nonceBytes {
		return nil, ErrTampered
	}
	ct, err := b64Dec(rec.Ciphertext)
	if err != nil || len(ct) == 0 {
		return nil, ErrTampered
	}
	priv, err := ecdh.X25519().NewPrivateKey(k.raw)
	if err != nil {
		return nil, ErrClosed
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, ErrTampered
	}
	defer clear(shared)

	meta := RecordMeta{
		ProxyOK:     rec.ProxyOK,
		Placeholder: rec.Placeholder,
		CertPEM:     rec.CertPEM,
		Domains:     rec.Domains,
	}
	if len(meta.Domains) == 0 {
		meta.Domains = nil
	}
	aad := recordAAD(k.vaultID, workspace, kind, name, rec.Version, meta)
	symKey, err := deriveRecordKey(shared, ephBytes, k.pub, aad)
	if err != nil {
		return nil, err
	}
	defer clear(symKey)

	pt, err := gcmOpen(symKey, nonce, ct, aad)
	if err != nil {
		return nil, ErrTampered
	}
	return pt, nil
}

func deriveRecordKey(shared, ephPub, vaultPub, aad []byte) ([]byte, error) {
	var info bytes.Buffer
	info.WriteString(aadDomain)
	info.WriteByte(0)
	info.Write(ephPub)
	info.Write(vaultPub)
	info.Write(aad)
	return hkdf.Key(sha256.New, shared, nil, info.String(), keyBytes)
}

func privAAD(vaultID string) []byte {
	b, _ := json.Marshal([]string{aadDomain, "priv", vaultID})
	return b
}

type recordAADPayload struct {
	Domain      string   `json:"d"`
	Type        string   `json:"t"`
	VaultID     string   `json:"v"`
	Workspace   string   `json:"w"`
	Kind        string   `json:"k"`
	Name        string   `json:"n"`
	Version     string   `json:"ver"`
	ProxyOK     bool     `json:"pok,omitempty"`
	Placeholder string   `json:"ph,omitempty"`
	CertPEM     string   `json:"cert,omitempty"`
	Domains     []string `json:"doms,omitempty"`
}

func recordAAD(vaultID, workspace, kind, name, version string, meta RecordMeta) []byte {
	doms := meta.Domains
	if len(doms) == 0 {
		doms = nil
	}
	b, _ := json.Marshal(recordAADPayload{
		Domain:      aadDomain,
		Type:        "record",
		VaultID:     vaultID,
		Workspace:   workspace,
		Kind:        kind,
		Name:        name,
		Version:     version,
		ProxyOK:     meta.ProxyOK,
		Placeholder: meta.Placeholder,
		CertPEM:     meta.CertPEM,
		Domains:     doms,
	})
	return b
}

func gcmSeal(key, plaintext, aad []byte) (nonce, ct []byte, err error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = randBytes(nonceBytes)
	if err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

func gcmOpen(key, nonce, ct, aad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, aad)
}

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func b64Enc(b []byte) string          { return base64.StdEncoding.EncodeToString(b) }
func b64Dec(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
