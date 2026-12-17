// Package auth is the web console's authentication: a one-time enrolment token
// printed in the terminal, passkeys verified with the standard library alone,
// sessions held in memory, and step-up assertions bound to one change.
package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// AlgES256 is the only algorithm accepted: COSE -7, ECDSA P-256 with SHA-256.
const AlgES256 = -7

const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified: Touch ID, a PIN, not merely a tap
	flagAT = 0x40 // attested credential data follows
)

// Relying party: the console lives at http://localhost:<port>, because a
// passkey needs a domain to bind to and an IP address cannot be one.
type RP struct {
	ID     string // "localhost"
	Origin string // "http://localhost:7300"
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// b64 decodes the base64url the browser's ArrayBuffers are sent as.
func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// B64 encodes bytes the way the page expects them.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// checkClientData: the type, the challenge this server issued, and the exact
// origin. Each is a separate refusal, and each has a failing test.
func (rp RP) checkClientData(raw []byte, wantType string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("clientDataJSON is not JSON: %w", err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("clientDataJSON.type is %q, not %q", cd.Type, wantType)
	}
	got, err := b64(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return errors.New("clientDataJSON.challenge is not the challenge this server issued")
	}
	if cd.Origin != rp.Origin {
		return fmt.Errorf("clientDataJSON.origin is %q, not %q", cd.Origin, rp.Origin)
	}
	if cd.CrossOrigin {
		return errors.New("the ceremony ran in a cross-origin frame")
	}
	return nil
}

// checkAuthData: the RP ID hash, and user presence and verification.
// Returns the flags byte.
func (rp RP) checkAuthData(ad []byte) (byte, error) {
	if len(ad) < 37 {
		return 0, errors.New("authenticatorData is too short")
	}
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad[:32], want[:]) != 1 {
		return 0, errors.New("authenticatorData is for another relying party")
	}
	flags := ad[32]
	if flags&flagUP == 0 {
		return flags, errors.New("the user-present flag is not set")
	}
	if flags&flagUV == 0 {
		return flags, errors.New("the user-verified flag is not set: a passkey here needs Touch ID or a PIN, not a tap")
	}
	return flags, nil
}

// Registration is what the page sends after navigator.credentials.create.
type Registration struct {
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	PublicKey         string `json:"publicKey"` // response.getPublicKey(): SPKI DER
	Alg               int    `json:"alg"`
}

// VerifyRegistration checks a new credential against the challenge issued
// for it, and returns its id and public key. The public key comes from the
// browser's getPublicKey(), as DER that crypto/x509 parses, so no CBOR is
// read. attestation is "none": proving which authenticator made the key buys
// nothing on a single-user machine.
func (rp RP) VerifyRegistration(reg Registration, challenge []byte) (id []byte, pub *ecdsa.PublicKey, err error) {
	if reg.Alg != AlgES256 {
		return nil, nil, fmt.Errorf("algorithm %d is not ES256 (-7), the only one accepted", reg.Alg)
	}
	id, err = b64(reg.CredentialID)
	if err != nil || len(id) == 0 || len(id) > 1023 {
		return nil, nil, errors.New("the credential id is missing or malformed")
	}
	cdj, err := b64(reg.ClientDataJSON)
	if err != nil {
		return nil, nil, errors.New("clientDataJSON is not base64url")
	}
	if err := rp.checkClientData(cdj, "webauthn.create", challenge); err != nil {
		return nil, nil, err
	}
	ad, err := b64(reg.AuthenticatorData)
	if err != nil {
		return nil, nil, errors.New("authenticatorData is not base64url")
	}
	flags, err := rp.checkAuthData(ad)
	if err != nil {
		return nil, nil, err
	}
	// The attested credential data names the credential; it must be the one
	// the page says it is.
	if flags&flagAT == 0 || len(ad) < 55 {
		return nil, nil, errors.New("authenticatorData carries no attested credential")
	}
	n := int(binary.BigEndian.Uint16(ad[53:55]))
	if len(ad) < 55+n || !bytes.Equal(ad[55:55+n], id) {
		return nil, nil, errors.New("the attested credential id is not the one sent")
	}
	der, err := b64(reg.PublicKey)
	if err != nil {
		return nil, nil, errors.New("the public key is not base64url")
	}
	pub, err = ParseP256(der)
	if err != nil {
		return nil, nil, err
	}
	return id, pub, nil
}

// ParseP256 parses an SPKI DER public key and requires P-256.
func ParseP256(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("the public key does not parse: %w", err)
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the public key is not ECDSA P-256")
	}
	return ec, nil
}

// Assertion is what the page sends after navigator.credentials.get.
type Assertion struct {
	ChallengeID       string `json:"challengeId"`
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

// VerifyAssertion checks a login or step-up assertion: the challenge, type
// and origin; the RP ID hash; user presence and verification; and the
// signature over authenticatorData ‖ SHA-256(clientDataJSON).
func (rp RP) VerifyAssertion(a Assertion, challenge []byte, pub *ecdsa.PublicKey) error {
	cdj, err := b64(a.ClientDataJSON)
	if err != nil {
		return errors.New("clientDataJSON is not base64url")
	}
	if err := rp.checkClientData(cdj, "webauthn.get", challenge); err != nil {
		return err
	}
	ad, err := b64(a.AuthenticatorData)
	if err != nil {
		return errors.New("authenticatorData is not base64url")
	}
	if _, err := rp.checkAuthData(ad); err != nil {
		return err
	}
	sig, err := b64(a.Signature)
	if err != nil {
		return errors.New("the signature is not base64url")
	}
	h := sha256.Sum256(cdj)
	signed := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	if !ecdsa.VerifyASN1(pub, signed[:], sig) {
		return errors.New("the signature does not verify")
	}
	return nil
}
