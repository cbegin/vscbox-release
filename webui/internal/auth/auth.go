package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Lifetimes.
const (
	EnrolTokenTTL   = 10 * time.Minute
	ChallengeTTL    = 2 * time.Minute
	SessionIdle     = 4 * time.Hour
	SessionAbsolute = 12 * time.Hour
	FailuresPerMin  = 5
)

// Errors a handler maps to a status.
var (
	ErrUnauthenticated = errors.New("not signed in")
	ErrRateLimited     = errors.New("too many failed sign-ins; wait a minute")
	ErrEnrolClosed     = errors.New("enrolment is closed: a passkey exists. Run `vscbox ui --enrol` in a terminal for a new token")
	ErrBadToken        = errors.New("the enrolment token is wrong, used or expired. Run `vscbox ui --enrol` for a new one")
	ErrNoChallenge     = errors.New("that challenge is unknown, used or expired")
	ErrLastPasskey     = errors.New("that is the only passkey; the page cannot remove it. `vscbox ui --enrol` in a terminal replaces a lost one")
	ErrUnknownPasskey  = errors.New("no such passkey")
)

// Passkey is one enrolled credential. Nothing here is a secret.
type Passkey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	PublicKey string    `json:"publicKey"` // SPKI DER, base64url
	Created   time.Time `json:"created"`
	LastUsed  time.Time `json:"lastUsed,omitempty"`
}

type challenge struct {
	value   []byte
	purpose string // "enrol", "register", "login", "stepup"
	binding [32]byte
	expires time.Time
}

type session struct {
	created, seen time.Time
}

// Manager holds every piece of auth state. Its mutex guards memory only and
// is never held across I/O a request waits on, nor across a response.
type Manager struct {
	RP  RP
	Dir string // ~/.vscbox/ui
	Now func() time.Time
	// OnEmpty is invoked without holding m.mu whenever active sessions drop to
	// zero (on Logout, expired-session eviction in Check, and Sweep), so an
	// unlocked vault key can be wiped immediately. Callers should make OnEmpty
	// idempotent.
	OnEmpty func()
	mu      sync.Mutex
	keys    []Passkey

	token        []byte // the enrolment token, if one is open
	tokenExpires time.Time

	challenges map[string]*challenge
	sessions   map[[32]byte]*session
	failures   []time.Time
}

// New loads the credentials in dir (creating dir 0700 if needed).
func New(rp RP, dir string) (*Manager, error) {
	m := &Manager{RP: rp, Dir: dir, Now: time.Now, challenges: map[string]*challenge{}, sessions: map[[32]byte]*session{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(m.credPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &m.keys); err != nil {
			return nil, fmt.Errorf("%s is not valid: %w", m.credPath(), err)
		}
	}
	return m, nil
}

func (m *Manager) credPath() string { return filepath.Join(m.Dir, "credentials") }

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// SetNow replaces the clock used by Manager under its lock, so tests can
// advance time safely while StartSweeper is running.
func (m *Manager) SetNow(fn func() time.Time) {
	m.mu.Lock()
	m.Now = fn
	m.mu.Unlock()
}

// OpenEnrolment makes a new single-use token, valid ten minutes, and returns
// it for the terminal. It goes in the URL's fragment, which a browser never
// sends to a server or puts in a Referer.
func (m *Manager) OpenEnrolment() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token = random(32)
	m.tokenExpires = m.Now().Add(EnrolTokenTTL)
	return B64(m.token)
}

// Enrolled reports whether any passkey exists.
func (m *Manager) Enrolled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.keys) > 0
}

// EnrolOpen reports whether an unspent, unexpired token exists.
func (m *Manager) EnrolOpen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.token != nil && m.Now().Before(m.tokenExpires)
}

func (m *Manager) checkToken(tok string) error {
	got, err := b64(tok)
	if err != nil || m.token == nil || m.Now().After(m.tokenExpires) || subtle.ConstantTimeCompare(got, m.token) != 1 {
		return ErrBadToken
	}
	return nil
}

// Challenge is what the page needs for one ceremony.
type Challenge struct {
	ID            string   `json:"challengeId"`
	Value         string   `json:"challenge"`
	RPID          string   `json:"rpId"`
	CredentialIDs []string `json:"credentialIds,omitempty"`
	UserID        string   `json:"userId,omitempty"`
	UserName      string   `json:"userName,omitempty"`
}

func (m *Manager) issue(purpose string, binding [32]byte) Challenge {
	id := B64(random(16))
	c := &challenge{value: random(32), purpose: purpose, binding: binding, expires: m.Now().Add(ChallengeTTL)}
	m.challenges[id] = c
	// Expired ones are swept whenever a new one is issued: there are few.
	for k, v := range m.challenges {
		if m.Now().After(v.expires) {
			delete(m.challenges, k)
		}
	}
	ch := Challenge{ID: id, Value: B64(c.value), RPID: m.RP.ID}
	for _, k := range m.keys {
		ch.CredentialIDs = append(ch.CredentialIDs, k.ID)
	}
	return ch
}

// take spends a challenge: it is gone whether or not what follows succeeds,
// so a failed attempt cannot be retried against it.
func (m *Manager) take(id, purpose string, binding [32]byte) (*challenge, error) {
	c, ok := m.challenges[id]
	delete(m.challenges, id)
	if !ok || c.purpose != purpose || m.Now().After(c.expires) || subtle.ConstantTimeCompare(c.binding[:], binding[:]) != 1 {
		return nil, ErrNoChallenge
	}
	return c, nil
}

var noBinding [32]byte

// EnrolChallenge checks the token without spending it, and issues a
// registration challenge. Enrolment is closed once a passkey exists unless a
// token was opened from the terminal (`vscbox ui --enrol`).
func (m *Manager) EnrolChallenge(tok string) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkToken(tok); err != nil {
		return Challenge{}, err
	}
	ch := m.issue("enrol", noBinding)
	ch.CredentialIDs = nil
	ch.UserID = B64(sha256Bytes("vscbox-console-user"))
	ch.UserName = "vscbox"
	return ch, nil
}

// Enrol verifies a registration made with the terminal's token, stores the
// passkey, spends the token and signs the user in.
func (m *Manager) Enrol(tok, challengeID, name string, reg Registration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkToken(tok); err != nil {
		return "", err
	}
	c, err := m.take(challengeID, "enrol", noBinding)
	if err != nil {
		return "", err
	}
	if err := m.addKey(reg, c.value, name); err != nil {
		return "", err
	}
	m.token = nil // single use
	return m.newSession(), nil
}

// RegisterChallenge is enrolment from a signed-in session: another passkey.
func (m *Manager) RegisterChallenge() Challenge {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.issue("register", noBinding)
	ch.UserID = B64(sha256Bytes("vscbox-console-user"))
	ch.UserName = "vscbox"
	return ch
}

// Register adds another passkey; the caller has checked the session.
func (m *Manager) Register(challengeID, name string, reg Registration) (Passkey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.take(challengeID, "register", noBinding)
	if err != nil {
		return Passkey{}, err
	}
	if err := m.addKey(reg, c.value, name); err != nil {
		return Passkey{}, err
	}
	return m.keys[len(m.keys)-1], nil
}

func (m *Manager) addKey(reg Registration, chal []byte, name string) error {
	id, pub, err := m.RP.VerifyRegistration(reg, chal)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	for _, k := range m.keys {
		if k.ID == B64(id) {
			return errors.New("that passkey is already enrolled")
		}
	}
	if name == "" {
		name = fmt.Sprintf("passkey %d", len(m.keys)+1)
	}
	if len(name) > 60 {
		name = name[:60]
	}
	keys := append(append([]Passkey{}, m.keys...), Passkey{ID: B64(id), Name: name, PublicKey: B64(der), Created: m.Now().UTC()})
	if err := m.save(keys); err != nil {
		return err
	}
	m.keys = keys
	return nil
}

// save writes the credentials by rename, mode 0600: they are public keys,
// not secrets, but anything that can write the file can sign in.
func (m *Manager) save(keys []Passkey) error {
	b, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.credPath() + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.credPath())
}

// LoginChallenge issues a challenge for any enrolled passkey.
func (m *Manager) LoginChallenge() (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limited() {
		return Challenge{}, ErrRateLimited
	}
	return m.issue("login", noBinding), nil
}

// Login verifies an assertion and starts a session.
func (m *Manager) Login(a Assertion) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limited() {
		return "", ErrRateLimited
	}
	if err := m.verify(a, "login", noBinding); err != nil {
		m.failures = append(m.failures, m.Now())
		return "", err
	}
	return m.newSession(), nil
}

func (m *Manager) verify(a Assertion, purpose string, binding [32]byte) error {
	c, err := m.take(a.ChallengeID, purpose, binding)
	if err != nil {
		return err
	}
	for i, k := range m.keys {
		if subtle.ConstantTimeCompare([]byte(k.ID), []byte(a.CredentialID)) != 1 {
			continue
		}
		der, _ := b64(k.PublicKey)
		pub, err := ParseP256(der)
		if err != nil {
			return err
		}
		if err := m.RP.VerifyAssertion(a, c.value, pub); err != nil {
			return err
		}
		m.keys[i].LastUsed = m.Now().UTC()
		_ = m.save(m.keys)
		return nil
	}
	return errors.New("that passkey is not enrolled here")
}

// limited: five failed sign-ins a minute. The token and signature cannot be
// guessed, so this is for noise, not defence.
func (m *Manager) limited() bool {
	cut := m.Now().Add(-time.Minute)
	kept := m.failures[:0]
	for _, t := range m.failures {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	m.failures = kept
	return len(m.failures) >= FailuresPerMin
}

// Sessions: a random 256-bit token the page keeps in sessionStorage and sends
// as a bearer token — no cookies at all. Held by its SHA-256 only.
func (m *Manager) newSession() string {
	tok := random(32)
	now := m.Now()
	m.sessions[sha256.Sum256(tok)] = &session{created: now, seen: now}
	return B64(tok)
}

func sha256Bytes(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// evictExpiredLocked removes every session past its idle or absolute lifetime
// and reports whether any session was evicted. Caller holds m.mu.
func (m *Manager) evictExpiredLocked(now time.Time) bool {
	evicted := false
	for k, s := range m.sessions {
		if now.Sub(s.seen) > SessionIdle || now.Sub(s.created) > SessionAbsolute {
			delete(m.sessions, k)
			evicted = true
		}
	}
	return evicted
}

// Check validates a bearer token and refreshes its idle timer.
func (m *Manager) Check(tok string) error {
	raw, err := b64(tok)
	if err != nil || len(raw) != 32 {
		return ErrUnauthenticated
	}
	m.mu.Lock()
	k := sha256.Sum256(raw)
	s, ok := m.sessions[k]
	now := m.Now()
	if !ok || now.Sub(s.seen) > SessionIdle || now.Sub(s.created) > SessionAbsolute {
		evicted := ok
		delete(m.sessions, k)
		if m.evictExpiredLocked(now) {
			evicted = true
		}
		empty := len(m.sessions) == 0
		cb := m.OnEmpty
		m.mu.Unlock()
		if evicted && empty && cb != nil {
			cb()
		}
		return ErrUnauthenticated
	}
	s.seen = now
	m.mu.Unlock()
	return nil
}

// Valid reports whether a bearer token refers to an active, unexpired session
// without refreshing its idle timer or invoking callbacks. Safe to call while
// another package holds its own mutex (OnEmpty is never called under m.mu).
func (m *Manager) Valid(tok string) bool {
	raw, err := b64(tok)
	if err != nil || len(raw) != 32 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sha256.Sum256(raw)]
	if !ok {
		return false
	}
	now := m.Now()
	return now.Sub(s.seen) <= SessionIdle && now.Sub(s.created) <= SessionAbsolute
}

// SessionTimes: when this session will end, idle and absolute.
func (m *Manager) SessionTimes(tok string) (idle, absolute time.Time) {
	raw, _ := b64(tok)
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[sha256.Sum256(raw)]; ok {
		return s.seen.Add(SessionIdle), s.created.Add(SessionAbsolute)
	}
	return time.Time{}, time.Time{}
}

// Logout ends one session. It stops nothing that is running.
func (m *Manager) Logout(tok string) {
	raw, err := b64(tok)
	if err != nil || len(raw) != 32 {
		return
	}
	m.mu.Lock()
	k := sha256.Sum256(raw)
	_, existed := m.sessions[k]
	delete(m.sessions, k)
	if m.evictExpiredLocked(m.Now()) {
		existed = true
	}
	empty := len(m.sessions) == 0
	cb := m.OnEmpty
	m.mu.Unlock()
	if existed && empty && cb != nil {
		cb()
	}
}

// Sweep evicts all expired sessions. When no active sessions remain, it calls
// OnEmpty outside m.mu so an unlocked vault key is wiped even when no HTTP
// requests arrive.
func (m *Manager) Sweep() {
	m.mu.Lock()
	m.evictExpiredLocked(m.Now())
	empty := len(m.sessions) == 0
	cb := m.OnEmpty
	m.mu.Unlock()
	if empty && cb != nil {
		cb()
	}
}

// StartSweeper launches a background goroutine calling Sweep on interval until
// ctx is cancelled. If interval <= 0, it defaults to 30 seconds.
func (m *Manager) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.Sweep()
			}
		}
	}()
}

// Passkeys lists them, oldest first.
func (m *Manager) Passkeys() []Passkey {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]Passkey{}, m.keys...)
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Revoke removes one passkey, never the last.
func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, k := range m.keys {
		if k.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return ErrUnknownPasskey
	}
	if len(m.keys) == 1 {
		return ErrLastPasskey
	}
	keys := append(append([]Passkey{}, m.keys[:idx]...), m.keys[idx+1:]...)
	if err := m.save(keys); err != nil {
		return err
	}
	m.keys = keys
	return nil
}

// Binding is what a step-up challenge is bound to: the one change it was
// issued for, hashed. The server computes it from the request that
// makes the change, never from anything the page says about the change.
func Binding(action, workspace, key string, value *string) [32]byte {
	v := "\x00unset"
	if value != nil {
		v = "\x01" + *value
	}
	b, _ := json.Marshal([]string{action, workspace, key, v})
	return sha256.Sum256(b)
}

// StepUpChallenge issues a challenge bound to one change.
func (m *Manager) StepUpChallenge(binding [32]byte) Challenge {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.issue("stepup", binding)
}

// VerifyStepUp checks a fresh assertion made for exactly this change, and
// spends its challenge.
func (m *Manager) VerifyStepUp(a Assertion, binding [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verify(a, "stepup", binding)
}

// publicKeyOf is for tests.
func publicKeyOf(k Passkey) (*ecdsa.PublicKey, error) {
	der, err := b64(k.PublicKey)
	if err != nil {
		return nil, err
	}
	return ParseP256(der)
}
