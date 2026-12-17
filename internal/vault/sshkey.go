package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
)

// GenerateSSHKey creates a fresh Ed25519 SSH key pair entirely in memory, so
// the private key never touches disk in plaintext. It returns the private key
// in OpenSSH's `openssh-key-v1` PEM format (unencrypted — it is immediately
// sealed into the vault) and the single-line authorized_keys public key.
func GenerateSSHKey(comment string) (privPEM []byte, pubLine string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	defer clear(priv)

	pubBlob := marshalEd25519PubBlob(pub)
	privPEM, err = marshalOpenSSHEd25519Private(pub, priv, pubBlob, comment)
	if err != nil {
		return nil, "", err
	}
	pubLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob)
	if comment != "" {
		pubLine += " " + comment
	}
	pubLine += "\n"
	return privPEM, pubLine, nil
}

func marshalEd25519PubBlob(pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	writeSSHString(&b, []byte("ssh-ed25519"))
	writeSSHString(&b, pub)
	return b.Bytes()
}

// marshalOpenSSHEd25519Private encodes an unencrypted Ed25519 key in OpenSSH's
// PROTOCOL.key ("openssh-key-v1") format.
func marshalOpenSSHEd25519Private(pub ed25519.PublicKey, priv ed25519.PrivateKey, pubBlob []byte, comment string) ([]byte, error) {
	var checkBytes [4]byte
	if _, err := rand.Read(checkBytes[:]); err != nil {
		return nil, err
	}
	check := binary.BigEndian.Uint32(checkBytes[:])

	var privBlock bytes.Buffer
	privBlock.Grow(160 + len(comment))
	_ = binary.Write(&privBlock, binary.BigEndian, check)
	_ = binary.Write(&privBlock, binary.BigEndian, check)
	writeSSHString(&privBlock, []byte("ssh-ed25519"))
	writeSSHString(&privBlock, pub)
	writeSSHString(&privBlock, priv) // 64 bytes: 32-byte seed || 32-byte pub
	writeSSHString(&privBlock, []byte(comment))
	// Pad to 8-byte cipher block size with 1, 2, 3, ...
	for pad := byte(1); privBlock.Len()%8 != 0; pad++ {
		privBlock.WriteByte(pad)
	}

	var outer bytes.Buffer
	outer.Grow(256 + len(pubBlob) + privBlock.Len())
	outer.WriteString("openssh-key-v1\x00")
	writeSSHString(&outer, []byte("none")) // ciphername
	writeSSHString(&outer, []byte("none")) // kdfname
	writeSSHString(&outer, nil)            // kdfoptions
	_ = binary.Write(&outer, binary.BigEndian, uint32(1))
	writeSSHString(&outer, pubBlob)
	writeSSHString(&outer, privBlock.Bytes())
	clear(privBlock.Bytes())

	// OpenSSH wraps base64 lines at 70 chars; pem.EncodeToMemory uses 64, which
	// OpenSSH accepts identically, and keeps stdlib encoding/pem.
	raw := outer.Bytes()
	out := pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: raw,
	})
	clear(raw)
	return out, nil
}

func writeSSHString(b *bytes.Buffer, s []byte) {
	_ = binary.Write(b, binary.BigEndian, uint32(len(s)))
	b.Write(s)
}

// FormatPubKeyComment ensures comment has no newlines or whitespace breaks.
func FormatPubKeyComment(host string) string {
	var b strings.Builder
	for _, r := range host {
		if r > ' ' && r != 0x7f {
			b.WriteRune(r)
		}
	}
	h := b.String()
	if h == "" {
		h = "local"
	}
	return "vscbox@" + h
}
