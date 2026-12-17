package cli

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/cbegin/vscbox/internal/out"
)

// The workspace's egress CA, made and read in Go (crypto/x509): an RSA-2048
// self-signed certificate valid for 3650 days, SHA-256, with
// basicConstraints critical CA:TRUE pathlen:0, keyUsage critical
// keyCertSign and cRLSign, and nameConstraints critical, permitted to the
// credential domains alone; an expiry check; and a SHA-256 fingerprint. The
// proxy reads the key and certificate as PEM.

// makeEgressCAMemory generates an RSA-2048 egress CA entirely in memory (no
// private key file ever written to disk): PKCS#8 PEM private key and self-signed
// certificate PEM, valid for 3650 days, name-constrained to domains.
func makeEgressCAMemory(cn string, domains []string) ([]byte, []byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, nil, err
	}
	subject, err := asn1.Marshal(pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "vscbox"}},
	})
	if err != nil {
		return nil, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return nil, nil, err
	}
	skid := sha1.Sum(info.PublicKey.Bytes)
	now := time.Now()
	t := &x509.Certificate{
		SubjectKeyId:                skid[:],
		SerialNumber:                serial,
		RawSubject:                  subject,
		NotBefore:                   now,
		NotAfter:                    now.Add(3650 * 24 * time.Hour),
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         domains,
		SignatureAlgorithm:          x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	defer clear(kder)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return key, cert, nil
}

// makeEgressCA makes the CA and writes key.pem and cert.pem into dir (kept for
// TestEgressCADNSScope).
func makeEgressCA(cn string, domains []string, dir string) ([]byte, []byte, error) {
	key, cert, err := makeEgressCAMemory(cn, domains)
	if err != nil {
		return nil, nil, err
	}
	for _, w := range []struct {
		f string
		b []byte
	}{{dir + "/key.pem", key}, {dir + "/cert.pem", cert}} {
		if err := os.WriteFile(w.f, w.b, 0o600); err != nil {
			return nil, nil, fmt.Errorf("%s: %s", w.f, out.ErrText(err))
		}
	}
	return key, cert, nil
}

// firstCert is the first PEM certificate in text, parsed (other blocks, such
// as the key before it, skipped).
func firstCert(text []byte) (*x509.Certificate, bool) {
	for {
		var b *pem.Block
		b, text = pem.Decode(text)
		if b == nil {
			return nil, false
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, false
		}
		return c, true
	}
}

// caKeyMatchesCert reports whether the first private key in keyPEM corresponds
// to the public key of the first certificate in certPEM.
func caKeyMatchesCert(keyPEM, certPEM []byte) bool {
	cert, ok := firstCert(certPEM)
	if !ok {
		return false
	}
	eq, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	rest := keyPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return false
		}
		if !strings.Contains(blk.Type, "PRIVATE KEY") {
			continue
		}
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if pub, ok := k.(interface{ Public() crypto.PublicKey }); ok {
				return eq.Equal(pub.Public())
			}
		}
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			return eq.Equal(&k.PublicKey)
		}
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			return eq.Equal(&k.PublicKey)
		}
		return false
	}
}

// caValidBytes is whether PEM cert bytes do not expire within d.
func caValidBytes(data []byte, d time.Duration) bool {
	c, ok := firstCert(data)
	return ok && !c.NotAfter.Before(time.Now().Add(d))
}

// caValidFor is whether the file's certificate does not expire within d;
// false for a file with no certificate it can read.
func caValidFor(f string, d time.Duration) bool {
	data, err := os.ReadFile(f)
	if err != nil {
		return false
	}
	return caValidBytes(data, d)
}

// certFingerprint is the SHA-256 of the certificate's DER, upper-case hex in
// colon-separated pairs (openssl's form). text is f's; with no certificate in
// it that can be read, that is said, naming f, and the result is status 1.
func certFingerprint(f, text string) (string, error) {
	c, ok := firstCert([]byte(text))
	if !ok {
		sayFileErr("read a certificate in", f, errors.New("no PEM certificate that parses"))
		return "", out.StatusErr(1)
	}
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, x := range sum {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, ":"), nil
}
