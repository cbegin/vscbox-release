// Package agent serves the console's Unix domain socket (~/.vscbox/ui/agent.sock)
// for terminal unlock approval.
//
// Security boundaries:
//   - Only the console's own UID may talk to agent.sock, verified via kernel
//     socket credentials (LOCAL_PEERCRED / LOCAL_PEERPID on Darwin).
//   - Every approval request carries kernel-inspected peer metadata (PID, UID,
//     executable, argv, parent, TTY) — never self-reported process info.
//   - Pending requests expire after DefaultTTL (60s), are capped at MaxPending,
//     and support strictly one-shot bundle delivery.
//   - PublicRequest never holds secret values.
package agent

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

const (
	DefaultTTL      = 60 * time.Second
	MaxConns        = 32
	MaxPending      = 8
	MaxRequestBytes = 64 * 1024

	maxWorkspaces   = 64
	maxSecretKeys   = 128
	maxExpiredTrack = 64
	expiredTrackTTL = 5 * time.Minute
)

var (
	ErrNotFound = errors.New("approval request not found")
	ErrExpired  = errors.New("approval request expired")
	ErrPeerUID  = errors.New("peer UID does not match console user")
)

var (
	validWorkspace = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	validSecretKey = regexp.MustCompile(`^[A-Z_][A-Za-z0-9_]{0,99}$`)
)

// PeerInfo holds kernel-verified metadata about the local process connected to
// agent.sock.
type PeerInfo struct {
	PID        int      `json:"pid"`
	UID        uint32   `json:"uid"`
	Exe        string   `json:"exe"`
	Comm       string   `json:"comm"`
	Argv       []string `json:"argv"`
	PPID       int      `json:"ppid"`
	ParentComm string   `json:"parentComm,omitempty"`
	ParentExe  string   `json:"parentExe,omitempty"`
	TTY        string   `json:"tty"`
}

// PublicRequest is the JSON-serializable view of a pending terminal approval
// request for HTTP responses and /api/v1/events. It never holds secret values.
type PublicRequest struct {
	ID               string    `json:"id"`
	Command          string    `json:"command"`
	Workspace        string    `json:"workspace,omitempty"`
	Workspaces       []string  `json:"workspaces,omitempty"`
	Scope            string    `json:"scope"`
	Keys             []string  `json:"keys,omitempty"`
	Hash             string    `json:"hash"`
	CreatedAt        time.Time `json:"createdAt"`
	ExpiresAt        time.Time `json:"expiresAt"`
	Peer             PeerInfo  `json:"peer"`
	ExeMatchesVscbox bool      `json:"exeMatchesVscbox"`
	Summary          string    `json:"summary"`
}

type wireRequest struct {
	Action     string   `json:"action"`
	Command    string   `json:"command,omitempty"`
	Workspace  string   `json:"workspace,omitempty"`
	Workspaces []string `json:"workspaces,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	Keys       []string `json:"keys,omitempty"`
}

type statusReply struct {
	OK          bool   `json:"ok"`
	Initialized bool   `json:"initialized"`
	Unlocked    bool   `json:"unlocked"`
	VaultID     string `json:"vault_id"`
}

type lockReply struct {
	OK     bool `json:"ok"`
	Locked bool `json:"locked"`
}

type errReply struct {
	OK     bool   `json:"ok"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type bundleReply struct {
	OK     bool          `json:"ok"`
	Bundle *vault.Bundle `json:"bundle"`
}

type resolution struct {
	bundle *vault.Bundle
	status string
	reason string
}

type pendingReq struct {
	pub    PublicRequest
	result chan resolution
}

// Manager listens on agent.sock, tracks pending terminal approval requests,
// and coordinates one-shot delivery of least-privilege decrypted bundles.
type Manager struct {
	Vault      *uivault.Holder
	VscboxPath string
	// ConsolePID, when > 0, causes handleRequest to reject direct children of
	// this vscbox-ui process so a console-launched vscbox job can never pop up
	// a self-approval prompt if a lock/unlock races with job startup.
	ConsolePID int
	Now        func() time.Time
	TTL        time.Duration
	Inspect    func(*net.UnixConn) (PeerInfo, error)

	mu        sync.Mutex
	ln        *net.UnixListener
	sockPath  string
	sockInfo  os.FileInfo
	starting  bool
	closed    bool
	closeDone chan struct{}
	pending   map[string]*pendingReq
	expired   map[string]time.Time
	changed   chan struct{}
	seq       int

	connSem chan struct{}
	wg      sync.WaitGroup
}

// New constructs an idle Manager ready to Listen on agent.sock.
func New(vaultHolder *uivault.Holder, vscboxPath string) *Manager {
	return &Manager{
		Vault:      vaultHolder,
		VscboxPath: vscboxPath,
		Now:        time.Now,
		TTL:        DefaultTTL,
		closeDone:  make(chan struct{}),
		pending:    make(map[string]*pendingReq),
		expired:    make(map[string]time.Time),
		changed:    make(chan struct{}),
		connSem:    make(chan struct{}, MaxConns),
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) ttl() time.Duration {
	if m.TTL > 0 {
		return m.TTL
	}
	return DefaultTTL
}

func (m *Manager) inspectCred(conn *net.UnixConn) (int, uint32, error) {
	if m.Inspect != nil {
		p, err := m.Inspect(conn)
		if err != nil {
			return 0, 0, err
		}
		return p.PID, p.UID, nil
	}
	return InspectPeerCred(conn)
}

func (m *Manager) inspect(conn *net.UnixConn) (PeerInfo, error) {
	if m.Inspect != nil {
		return m.Inspect(conn)
	}
	return InspectPeer(conn)
}

// Listen validates the parent directory and socket path, binds a mode-0600 Unix
// domain socket at sockPath, and starts accepting connections in the background.
func (m *Manager) Listen(sockPath string) error {
	if sockPath == "" {
		return errors.New("empty agent socket path")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("agent manager is closed")
	}
	if m.ln != nil || m.starting {
		m.mu.Unlock()
		return errors.New("agent manager is already listening")
	}
	m.starting = true
	m.mu.Unlock()

	started := false
	defer func() {
		if !started {
			m.mu.Lock()
			m.starting = false
			m.mu.Unlock()
		}
	}()

	parent := filepath.Dir(sockPath)
	if _, err := os.Lstat(parent); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("agent socket dir %s: %w", parent, err)
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("create agent socket dir %s: %w", parent, err)
		}
	}
	// Open parent with O_DIRECTORY|O_NOFOLLOW and tighten via Fchmod so a
	// symlink swap on parent cannot redirect chmod or socket binding.
	pfd, err := syscall.Open(parent, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("agent socket dir %s: %w", parent, err)
	}
	var pst syscall.Stat_t
	if err := syscall.Fstat(pfd, &pst); err != nil {
		_ = syscall.Close(pfd)
		return fmt.Errorf("stat agent socket dir %s: %w", parent, err)
	}
	myUID := uint32(os.Geteuid())
	if pst.Uid != myUID {
		_ = syscall.Close(pfd)
		return fmt.Errorf("agent socket dir %s is not owned by the current user", parent)
	}
	if pst.Mode&(0o077|syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
		if err := syscall.Fchmod(pfd, 0o700); err != nil {
			_ = syscall.Close(pfd)
			return fmt.Errorf("tighten agent socket dir %s: %w", parent, err)
		}
		if err := syscall.Fstat(pfd, &pst); err != nil || pst.Mode&(0o077|syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
			_ = syscall.Close(pfd)
			return fmt.Errorf("agent socket dir %s has unsafe mode", parent)
		}
	}
	_ = syscall.Close(pfd)

	// Serialize concurrent Listen() calls per ui/ directory across the stale-
	// socket probe, unlink, bind, and chmod so two consoles starting together
	// can never unlink each other's freshly bound live socket.
	unlockDir, err := lockAgentDir(parent, myUID)
	if err != nil {
		return err
	}
	defer unlockDir()

	if st, err := os.Lstat(sockPath); err == nil {
		// Never unlink a regular file, symlink, FIFO, or directory.
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket at %s", sockPath)
		}
		if raw, ok := st.Sys().(*syscall.Stat_t); ok && raw.Uid != myUID {
			return fmt.Errorf("agent socket %s is not owned by the current user", sockPath)
		}
		// Probe whether another console agent is actively listening.
		probe, derr := net.DialTimeout("unix", unixSockAddr(sockPath), 200*time.Millisecond)
		if derr == nil {
			_ = probe.Close()
			return fmt.Errorf("another console agent is already listening on %s", sockPath)
		}
		if !errors.Is(derr, syscall.ECONNREFUSED) && !errors.Is(derr, os.ErrNotExist) && !errors.Is(derr, syscall.ENOENT) {
			return fmt.Errorf("could not verify stale socket %s: %w", sockPath, derr)
		}
		// Only unlink on ECONNREFUSED and only if Lstat still names the exact
		// same socket inode (if ENOENT, st already vanished; anything now at
		// sockPath would be a brand-new socket).
		if errors.Is(derr, syscall.ECONNREFUSED) {
			if err := removeSocketIfSameErr(sockPath, st); err != nil {
				return fmt.Errorf("remove stale agent socket %s: %w", sockPath, err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat agent socket %s: %w", sockPath, err)
	}

	rawLn, err := net.Listen("unix", unixSockAddr(sockPath))
	if err != nil {
		return fmt.Errorf("listen on agent socket %s: %w", sockPath, err)
	}
	ul := rawLn.(*net.UnixListener)
	// We handle removal in Close() only after verifying Lstat still reports the
	// exact socket inode we bound.
	ul.SetUnlinkOnClose(false)

	boundInfo, berr := os.Lstat(sockPath)
	if berr != nil || boundInfo.Mode()&os.ModeSocket == 0 {
		_ = ul.Close()
		if berr != nil {
			return fmt.Errorf("stat bound agent socket %s: %w", sockPath, berr)
		}
		return fmt.Errorf("agent socket %s is not a socket after bind", sockPath)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ul.Close()
		removeSocketIfSame(sockPath, boundInfo)
		return fmt.Errorf("chmod agent socket %s: %w", sockPath, err)
	}
	st, err := os.Lstat(sockPath)
	if err != nil || st.Mode()&os.ModeSocket == 0 || !os.SameFile(st, boundInfo) || st.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		_ = ul.Close()
		removeSocketIfSame(sockPath, boundInfo)
		if err != nil {
			return fmt.Errorf("verify agent socket %s: %w", sockPath, err)
		}
		return fmt.Errorf("agent socket %s has unexpected mode %v", sockPath, st.Mode())
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = ul.Close()
		removeSocketIfSame(sockPath, st)
		return errors.New("agent manager is closed")
	}
	m.ln = ul
	m.sockPath = sockPath
	m.sockInfo = st
	m.starting = false
	started = true
	// Increment WaitGroup under m.mu before publishing m.ln so a concurrent
	// Close() can never race m.wg.Wait() against m.wg.Add(1).
	m.wg.Add(1)
	m.mu.Unlock()

	go m.acceptLoop(ul)
	return nil
}

// Close stops accepting new connections, cancels all pending approval requests
// with status "shutdown", waits for active handlers to finish, and removes the
// socket file (only if it is still the same Unix socket we bound). Concurrent
// Close calls block until the first Close completes teardown.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		done := m.closeDone
		m.mu.Unlock()
		if done != nil {
			<-done
		}
		return nil
	}
	m.closed = true
	done := m.closeDone
	ln := m.ln
	sockPath := m.sockPath
	sockInfo := m.sockInfo
	m.ln = nil
	if len(m.pending) > 0 {
		for id, pr := range m.pending {
			delete(m.pending, id)
			pr.result <- resolution{status: "shutdown", reason: "console is shutting down"}
		}
		m.notifyLocked()
	}
	m.mu.Unlock()

	defer func() {
		if done != nil {
			close(done)
		}
	}()

	var closeErr error
	if ln != nil {
		closeErr = ln.Close()
	}
	m.wg.Wait()
	if sockPath != "" {
		removeSocketIfSame(sockPath, sockInfo)
	}
	return closeErr
}

func lockAgentDir(parent string, myUID uint32) (func(), error) {
	lockPath := filepath.Join(parent, "agent.lock")
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open agent lock %s: %w", lockPath, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("stat agent lock %s: %w", lockPath, err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("agent lock %s is not a regular file", lockPath)
	}
	if st.Uid != myUID {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("agent lock %s is not owned by the current user", lockPath)
	}
	if st.Mode&(0o077|syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
		_ = syscall.Fchmod(fd, 0o600)
	}
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("lock agent dir %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)
	}, nil
}

func removeSocketIfSameErr(sockPath string, want os.FileInfo) error {
	st, err := os.Lstat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket at %s", sockPath)
	}
	if want != nil && !os.SameFile(st, want) {
		return nil
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func removeSocketIfSame(sockPath string, want os.FileInfo) {
	_ = removeSocketIfSameErr(sockPath, want)
}

// unixSockAddr returns sockPath as-is when it fits within macOS's 104-byte
// sockaddr_un.sun_path limit, or a shorter path relative to the physical
// current working directory when available. All Lstat/chmod checks still run
// on sockPath.
func unixSockAddr(sockPath string) string {
	if len(sockPath) < 100 {
		return sockPath
	}
	best := sockPath
	tryRel := func(base, target string) {
		if rel, err := filepath.Rel(base, target); err == nil && len(rel) < len(best) {
			best = rel
		}
	}
	if wd, err := os.Getwd(); err == nil {
		// Compute relative paths strictly against physical cwd (EvalSymlinks)
		// because the kernel resolves ".." relative to the physical directory,
		// not logical $PWD.
		if rwd, err := filepath.EvalSymlinks(wd); err == nil {
			tryRel(rwd, sockPath)
			if rdir, err := filepath.EvalSymlinks(filepath.Dir(sockPath)); err == nil {
				tryRel(rwd, filepath.Join(rdir, filepath.Base(sockPath)))
			}
		}
	}
	return best
}

func (m *Manager) acceptLoop(ul *net.UnixListener) {
	defer m.wg.Done()
	for {
		conn, err := ul.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			m.mu.Lock()
			closed := m.closed
			m.mu.Unlock()
			if closed {
				return
			}
			// Back off briefly on transient accept errors (e.g. EMFILE) to
			// avoid a 100% CPU tight spin.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if m.connSem != nil {
			select {
			case m.connSem <- struct{}{}:
			default:
				_ = writeReply(conn, errReply{OK: false, Status: "busy", Reason: "too many concurrent agent connections"})
				_ = conn.Close()
				continue
			}
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			if m.connSem != nil {
				defer func() { <-m.connSem }()
			}
			m.handleConn(conn)
		}()
	}
}

func (m *Manager) handleConn(conn *net.UnixConn) {
	defer conn.Close()

	// Verify peer UID and PID from the kernel before reading any message.
	// Fast status/lock actions need only LOCAL_PEERCRED/LOCAL_PEERPID; full
	// process inspection (PROC_PIDPATHINFO + KERN_PROCARGS2) runs only for
	// credential requests.
	pid, uid, err := m.inspectCred(conn)
	if err != nil {
		reason := "peer verification failed"
		if errors.Is(err, ErrPeerUID) {
			reason = ErrPeerUID.Error()
		}
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: reason})
		return
	}
	if uid != uint32(os.Geteuid()) {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: ErrPeerUID.Error()})
		return
	}
	if pid <= 0 {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "invalid peer pid"})
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReaderSize(conn, 4096)
	line, err := readBoundedLine(br, MaxRequestBytes)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "request exceeds maximum size"})
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	// Reject pipelined trailing bytes before queueing or broadcasting so a
	// client cannot churn pending approvals with extra data in one write.
	if br.Buffered() > 0 {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "unexpected trailing data after request"})
		return
	}

	var req wireRequest
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "invalid request JSON"})
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "unexpected trailing data in request"})
		return
	}

	switch req.Action {
	case "status":
		if req.Command != "" || req.Workspace != "" || len(req.Workspaces) > 0 || req.Scope != "" || len(req.Keys) > 0 {
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "unexpected fields for status action"})
			return
		}
		m.handleStatus(conn)
	case "lock":
		if req.Command != "" || req.Workspace != "" || len(req.Workspaces) > 0 || req.Scope != "" || len(req.Keys) > 0 {
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "unexpected fields for lock action"})
			return
		}
		m.handleLock(conn)
	case "request":
		peer, err := m.inspect(conn)
		if err != nil {
			reason := "peer verification failed"
			if errors.Is(err, ErrPeerUID) {
				reason = ErrPeerUID.Error()
			}
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: reason})
			return
		}
		if peer.UID != uint32(os.Geteuid()) {
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: ErrPeerUID.Error()})
			return
		}
		if peer.PID <= 0 {
			_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "invalid peer pid"})
			return
		}
		if peer.Argv == nil {
			peer.Argv = []string{}
		}
		m.handleRequest(conn, br, peer, req)
	default:
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: "unknown action"})
	}
}

func (m *Manager) handleStatus(conn *net.UnixConn) {
	var st uivault.State
	if m.Vault != nil {
		st = m.Vault.State()
	}
	_ = writeReply(conn, statusReply{
		OK:          true,
		Initialized: st.Initialized,
		Unlocked:    st.Unlocked,
		VaultID:     st.VaultID,
	})
}

func (m *Manager) handleLock(conn *net.UnixConn) {
	if m.Vault != nil {
		m.Vault.Lock()
	}
	m.CancelAll("locked", "console vault locked")
	// Always wake Changed() on explicit lock over agent.sock so open browser
	// tabs immediately push the locked vault state even when no approval was
	// pending.
	m.mu.Lock()
	m.notifyLocked()
	m.mu.Unlock()
	_ = writeReply(conn, lockReply{OK: true, Locked: true})
}

func (m *Manager) handleRequest(conn *net.UnixConn, br *bufio.Reader, peer PeerInfo, req wireRequest) {
	if m.ConsolePID > 0 && (peer.PID == m.ConsolePID || peer.PPID == m.ConsolePID) {
		_ = writeReply(conn, errReply{OK: false, Status: "locked", Reason: "console-launched command cannot request interactive approval"})
		return
	}
	normWS, normKeys, err := validateRequest(req)
	if err != nil {
		_ = writeReply(conn, errReply{OK: false, Status: "refused", Reason: err.Error()})
		return
	}

	if m.Vault == nil {
		_ = writeReply(conn, errReply{OK: false, Status: "uninitialized", Reason: "vault is not initialized"})
		return
	}
	st := m.Vault.State()
	if !st.Initialized {
		_ = writeReply(conn, errReply{OK: false, Status: "uninitialized", Reason: "vault is not initialized"})
		return
	}
	if !st.Unlocked {
		_ = writeReply(conn, errReply{OK: false, Status: "locked", Reason: "console vault is locked"})
		return
	}

	id := randomHex(16)
	ttl := m.ttl()
	created := m.now().UTC()
	expires := created.Add(ttl)
	matches := exeMatches(peer.Exe, m.VscboxPath)
	hash := requestHash(id, req.Command, req.Workspace, normWS, req.Scope, normKeys, peer, matches)
	summary := buildSummary(req.Command, req.Workspace, normWS, normKeys, peer, matches)

	pub := PublicRequest{
		ID:               id,
		Command:          req.Command,
		Workspace:        req.Workspace,
		Workspaces:       normWS,
		Scope:            req.Scope,
		Keys:             normKeys,
		Hash:             hash,
		CreatedAt:        created,
		ExpiresAt:        expires,
		Peer:             clonePeer(peer),
		ExeMatchesVscbox: matches,
		Summary:          summary,
	}
	pr := &pendingReq{
		pub:    pub,
		result: make(chan resolution, 1),
	}

	m.mu.Lock()
	m.pruneExpiredLocked(created)
	if m.closed {
		m.mu.Unlock()
		_ = writeReply(conn, errReply{OK: false, Status: "shutdown", Reason: "console is shutting down"})
		return
	}
	// Re-check vault lock state under m.mu so a concurrent Vault.Lock() +
	// CancelAll() can never miss a request being inserted here.
	if !m.Vault.Unlocked() {
		m.mu.Unlock()
		_ = writeReply(conn, errReply{OK: false, Status: "locked", Reason: "console vault is locked"})
		return
	}
	if len(m.pending) >= MaxPending {
		m.mu.Unlock()
		_ = writeReply(conn, errReply{OK: false, Status: "busy", Reason: "too many pending approval requests"})
		return
	}
	m.pending[id] = pr
	m.notifyLocked()
	m.mu.Unlock()

	// Watch for client disconnect (EOF) or unexpected trailing protocol bytes
	// in a helper goroutine. Because the protocol is strictly one JSON line per
	// connection, any post-request byte cancels the pending request instead of
	// spinning on client-sent data.
	eofCh := make(chan struct{})
	go func() {
		defer close(eofCh)
		var scratch [1]byte
		_, _ = br.Read(scratch[:])
	}()
	defer func() {
		_ = conn.Close()
		<-eofCh
	}()

	timer := time.NewTimer(ttl)
	defer timer.Stop()

	var res resolution
	select {
	case res = <-pr.result:
	case <-timer.C:
		if !m.expireIfPresent(id) {
			res = <-pr.result
		} else {
			res = resolution{status: "expired", reason: expiryReason(ttl)}
		}
	case <-eofCh:
		if !m.removeIfPresent(id) {
			res = <-pr.result
		}
		return
	}

	if res.bundle != nil {
		b, err := json.Marshal(bundleReply{OK: true, Bundle: res.bundle})
		if err != nil {
			_ = writeReply(conn, errReply{OK: false, Status: "failed", Reason: "could not encode vault bundle"})
			return
		}
		// Zero the exact json.Marshal backing array immediately on return
		// (never append('\n') to b, which would reallocate at size-class
		// boundaries and abandon an unzeroed plaintext copy on the heap).
		defer clear(b)
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		bufs := net.Buffers{b, []byte{'\n'}}
		_, _ = bufs.WriteTo(conn)
		return
	}

	status := res.status
	if status == "" {
		status = "denied"
	}
	_ = writeReply(conn, errReply{OK: false, Status: status, Reason: res.reason})
}

// List prunes expired entries and returns all pending approval requests sorted
// oldest-first.
func (m *Manager) List() []PublicRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.now())
	out := make([]PublicRequest, 0, len(m.pending))
	for _, pr := range m.pending {
		out = append(out, clonePublicRequest(pr.pub))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns the pending request with id, or ErrExpired / ErrNotFound.
func (m *Manager) Get(id string) (PublicRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.now())
	if pr, ok := m.pending[id]; ok {
		return clonePublicRequest(pr.pub), nil
	}
	if _, ok := m.expired[id]; ok {
		return PublicRequest{}, ErrExpired
	}
	return PublicRequest{}, ErrNotFound
}

// Deliver atomically removes id and sends bundle once to the waiting terminal
// connection. Returns ErrExpired if expired or ErrNotFound if already resolved
// or unknown.
func (m *Manager) Deliver(id string, bundle *vault.Bundle) error {
	if bundle == nil {
		return errors.New("nil bundle")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Vault != nil && !m.Vault.Unlocked() {
		return uivault.ErrLocked
	}
	now := m.now()
	m.pruneExpiredLocked(now)
	pr, ok := m.pending[id]
	if !ok {
		if _, exp := m.expired[id]; exp {
			return ErrExpired
		}
		return ErrNotFound
	}
	delete(m.pending, id)
	pr.result <- resolution{bundle: bundle}
	m.notifyLocked()
	return nil
}

// Deny atomically removes id and rejects the waiting terminal connection with
// status "denied".
func (m *Manager) Deny(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.now())
	pr, ok := m.pending[id]
	if !ok {
		if _, exp := m.expired[id]; exp {
			return ErrExpired
		}
		return ErrNotFound
	}
	delete(m.pending, id)
	pr.result <- resolution{status: "denied", reason: "approval request denied in console"}
	m.notifyLocked()
	return nil
}

// CancelAll atomically drains all pending requests and replies to each waiting
// terminal connection with the given status and reason.
func (m *Manager) CancelAll(status, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pending) == 0 {
		return
	}
	for id, pr := range m.pending {
		delete(m.pending, id)
		pr.result <- resolution{status: status, reason: reason}
	}
	m.notifyLocked()
}

// Notify wakes subscribers waiting on Changed() (for example /api/v1/events
// when the vault locks with zero pending approvals).
func (m *Manager) Notify() {
	m.mu.Lock()
	m.notifyLocked()
	m.mu.Unlock()
}

// Changed returns a broadcast channel that is closed whenever pending
// approvals change (or on explicit agent lock). Callers should capture
// Changed() before reading List() so no state transition is missed.
func (m *Manager) Changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

// PendingCount returns the number of currently active pending requests.
func (m *Manager) PendingCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.now())
	return len(m.pending)
}

// Seq advances on every state transition.
func (m *Manager) Seq() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq
}

func (m *Manager) notifyLocked() {
	m.seq++
	close(m.changed)
	m.changed = make(chan struct{})
}

func (m *Manager) removeIfPresent(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[id]; !ok {
		return false
	}
	delete(m.pending, id)
	m.notifyLocked()
	return true
}

func (m *Manager) expireIfPresent(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[id]; !ok {
		return false
	}
	delete(m.pending, id)
	m.recordExpiredLocked(id, m.now())
	m.notifyLocked()
	return true
}

func (m *Manager) pruneExpiredLocked(now time.Time) {
	changed := false
	for id, pr := range m.pending {
		if !now.Before(pr.pub.ExpiresAt) {
			delete(m.pending, id)
			m.recordExpiredLocked(id, now)
			pr.result <- resolution{status: "expired", reason: expiryReason(m.ttl())}
			changed = true
		}
	}
	for id, at := range m.expired {
		if now.Sub(at) > expiredTrackTTL {
			delete(m.expired, id)
		}
	}
	if changed {
		m.notifyLocked()
	}
}

func (m *Manager) recordExpiredLocked(id string, now time.Time) {
	if len(m.expired) >= maxExpiredTrack {
		var oldestID string
		var oldestAt time.Time
		for k, at := range m.expired {
			if oldestID == "" || at.Before(oldestAt) {
				oldestID, oldestAt = k, at
			}
		}
		if oldestID != "" {
			delete(m.expired, oldestID)
		}
	}
	m.expired[id] = now
}

func expiryReason(ttl time.Duration) string {
	if ttl >= time.Second {
		return fmt.Sprintf("approval request timed out after %ds", int(ttl/time.Second))
	}
	return fmt.Sprintf("approval request timed out after %s", ttl)
}

func validateRequest(req wireRequest) (workspaces []string, keys []string, err error) {
	var wantScope string
	allowKeys := false
	multi := false

	switch req.Command {
	case "password":
		wantScope = "password"
	case "verify":
		wantScope = "secrets"
	case "secret copy":
		wantScope = "secrets"
		allowKeys = true
	case "allow":
		wantScope = "egress"
	case "up", "reset", "restart":
		wantScope = "full"
	case "vm restart":
		wantScope = "multi"
		multi = true
	default:
		return nil, nil, fmt.Errorf("unsupported command %q", req.Command)
	}

	if req.Scope != wantScope {
		return nil, nil, fmt.Errorf("scope %q is not valid for command %q (want %q)", req.Scope, req.Command, wantScope)
	}

	if multi {
		if req.Workspace != "" {
			return nil, nil, errors.New("workspace must be empty for vm restart")
		}
		if len(req.Keys) > 0 {
			return nil, nil, errors.New("keys are not allowed for vm restart")
		}
		if len(req.Workspaces) == 0 {
			return nil, nil, errors.New("vm restart requires at least one workspace")
		}
		if len(req.Workspaces) > maxWorkspaces {
			return nil, nil, fmt.Errorf("too many workspaces (max %d)", maxWorkspaces)
		}
		seen := make(map[string]struct{}, len(req.Workspaces))
		ws := make([]string, 0, len(req.Workspaces))
		for _, w := range req.Workspaces {
			if !validWorkspace.MatchString(w) {
				return nil, nil, fmt.Errorf("invalid workspace name %q", w)
			}
			if _, dup := seen[w]; dup {
				continue
			}
			seen[w] = struct{}{}
			ws = append(ws, w)
		}
		sort.Strings(ws)
		return ws, nil, nil
	}

	if !validWorkspace.MatchString(req.Workspace) {
		return nil, nil, fmt.Errorf("invalid workspace name %q", req.Workspace)
	}
	if len(req.Workspaces) > 0 {
		return nil, nil, fmt.Errorf("workspaces list is not allowed for command %q", req.Command)
	}
	if len(req.Keys) > 0 {
		if !allowKeys {
			return nil, nil, fmt.Errorf("keys are not allowed for command %q", req.Command)
		}
		if len(req.Keys) > maxSecretKeys {
			return nil, nil, fmt.Errorf("too many secret keys (max %d)", maxSecretKeys)
		}
		seen := make(map[string]struct{}, len(req.Keys))
		ks := make([]string, 0, len(req.Keys))
		for _, k := range req.Keys {
			if !validSecretKey.MatchString(k) {
				return nil, nil, fmt.Errorf("invalid secret key name %q", k)
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return nil, ks, nil
	}
	return nil, nil, nil
}

// exeMatches compares the kernel-reported peer executable (from PROC_PIDPATHINFO)
// against the console's own vscbox binary by inode. It requires that no path
// component of peerExe is a symlink (closing both leaf and parent-directory
// symlink swaps after unlink), requires a regular file via os.Lstat, and fails
// closed on any stat error.
func exeMatches(peerExe, vscboxPath string) bool {
	if peerExe == "" || vscboxPath == "" {
		return false
	}
	cleanPeer := filepath.Clean(peerExe)
	realPeer, err := filepath.EvalSymlinks(cleanPeer)
	if err != nil || realPeer != cleanPeer {
		return false
	}
	fiPeer, err1 := os.Lstat(cleanPeer)
	if err1 != nil || !fiPeer.Mode().IsRegular() {
		return false
	}
	fiVsc, err2 := os.Stat(vscboxPath)
	if err2 != nil || !fiVsc.Mode().IsRegular() {
		return false
	}
	return os.SameFile(fiPeer, fiVsc)
}

func requestHash(id, command, workspace string, workspaces []string, scope string, keys []string, peer PeerInfo, matches bool) string {
	ws := workspaces
	if ws == nil {
		ws = []string{}
	}
	ks := keys
	if ks == nil {
		ks = []string{}
	}
	argv := peer.Argv
	if argv == nil {
		argv = []string{}
	}
	tuple := []any{
		id,
		command,
		workspace,
		ws,
		scope,
		ks,
		peer.PID,
		peer.UID,
		peer.Exe,
		peer.Comm,
		argv,
		peer.PPID,
		peer.ParentExe,
		peer.ParentComm,
		peer.TTY,
		matches,
	}
	b, _ := json.Marshal(tuple)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func buildSummary(command, workspace string, workspaces, keys []string, peer PeerInfo, matches bool) string {
	var base string
	switch command {
	case "password":
		base = fmt.Sprintf("unlock editor password for workspace %s (`vscbox password`, pid %d)", workspace, peer.PID)
	case "verify":
		base = fmt.Sprintf("unlock secrets for workspace %s (`vscbox verify`, pid %d)", workspace, peer.PID)
	case "secret copy":
		if len(keys) > 0 {
			base = fmt.Sprintf("unlock secrets (%s) for workspace %s (`vscbox secret copy`, pid %d)", strings.Join(keys, ", "), workspace, peer.PID)
		} else {
			base = fmt.Sprintf("unlock secrets for workspace %s (`vscbox secret copy`, pid %d)", workspace, peer.PID)
		}
	case "allow":
		base = fmt.Sprintf("unlock egress secrets and CA key for workspace %s (`vscbox allow`, pid %d)", workspace, peer.PID)
	case "vm restart":
		base = fmt.Sprintf("unlock workspaces %s (`vscbox vm restart`, pid %d)", strings.Join(workspaces, ", "), peer.PID)
	default:
		base = fmt.Sprintf("unlock workspace %s (`vscbox %s`, pid %d)", workspace, command, peer.PID)
	}
	if !matches {
		base += " — WARNING: requester binary does not match vscbox"
	}
	return base
}

func clonePeer(p PeerInfo) PeerInfo {
	out := p
	if p.Argv != nil {
		out.Argv = append([]string{}, p.Argv...)
	} else {
		out.Argv = []string{}
	}
	return out
}

func clonePublicRequest(r PublicRequest) PublicRequest {
	out := r
	if r.Workspaces != nil {
		out.Workspaces = append([]string{}, r.Workspaces...)
	}
	if r.Keys != nil {
		out.Keys = append([]string{}, r.Keys...)
	}
	out.Peer = clonePeer(r.Peer)
	return out
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

var errLineTooLong = errors.New("request line too long")

func readBoundedLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > max {
			return nil, errLineTooLong
		}
		line = append(line, frag...)
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return line, nil
		}
		return nil, err
	}
}

func writeReply(conn *net.UnixConn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(b)
	return err
}
