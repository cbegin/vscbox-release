package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/vault"
)

const (
	agentStatusTimeout  = 500 * time.Millisecond
	agentLockTimeout    = 2 * time.Second
	agentRequestTimeout = 65 * time.Second
	agentSmallReplyMax  = 4096
	agentBundleReplyMax = 2 << 20 // 2 MiB: bundles with secrets, CA key, and git key
)

var errAgentReplyTooLong = errors.New("console reply exceeds maximum size")

// Wire structs matching webui/internal/agent/agent.go exactly. The server
// decodes requests with DisallowUnknownFields().
type agentRequest struct {
	Action     string   `json:"action"`
	Command    string   `json:"command,omitempty"`
	Workspace  string   `json:"workspace,omitempty"`
	Workspaces []string `json:"workspaces,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	Keys       []string `json:"keys,omitempty"`
}

type agentStatusReply struct {
	OK          bool   `json:"ok"`
	Initialized bool   `json:"initialized"`
	Unlocked    bool   `json:"unlocked"`
	VaultID     string `json:"vault_id"`
}

type agentLockReply struct {
	OK     bool   `json:"ok"`
	Locked bool   `json:"locked"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type agentRequestReply struct {
	OK     bool          `json:"ok"`
	Status string        `json:"status"`
	Reason string        `json:"reason"`
	Bundle *vault.Bundle `json:"bundle"`
}

// checkAgentSocket verifies <vscboxHome>/ui (real directory, not symlink) and
// <vscboxHome>/ui/agent.sock (real Unix socket, not symlink or regular file).
// Returns (false, nil) when either path is absent, (true, nil) when safe to
// dial, or a refusal error if either path was replaced with a symlink or wrong
// file type.
func (a *app) checkAgentSocket() (bool, error) {
	uiDir := filepath.Join(a.env.VscboxHome, "ui")
	st, err := os.Lstat(uiDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, out.FailErr("could not inspect " + uiDir + ": " + out.ErrText(err))
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, out.RefusedErr(uiDir + " is a symlink; refusing to follow it")
	}
	if !st.IsDir() {
		return false, out.RefusedErr(uiDir + " is not a directory")
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); ok && raw.Uid != uint32(os.Geteuid()) {
		return false, out.RefusedErr(uiDir + " is not owned by the current user")
	}
	if st.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false, out.RefusedErr(uiDir + " has unsafe permissions; run: chmod 700 " + uiDir)
	}
	sock := a.agentSocketPath()
	sst, err := os.Lstat(sock)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, out.FailErr("could not inspect " + sock + ": " + out.ErrText(err))
	}
	if sst.Mode()&os.ModeSymlink != 0 {
		return false, out.RefusedErr(sock + " is a symlink; refusing to connect through it")
	}
	if sst.Mode()&os.ModeSocket == 0 {
		return false, out.RefusedErr(sock + " is not a Unix socket")
	}
	if raw, ok := sst.Sys().(*syscall.Stat_t); ok && raw.Uid != uint32(os.Geteuid()) {
		return false, out.RefusedErr(sock + " is not owned by the current user")
	}
	if sst.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false, out.RefusedErr(sock + " has unsafe permissions; refusing to connect")
	}
	return true, nil
}

// unixSockAddr returns sockPath as-is when it fits within macOS's 104-byte
// sockaddr_un.sun_path limit, or a shorter path relative to the physical
// current working directory when available. Callers still perform all
// Lstat/symlink/UID/mode checks on the full absolute sockPath before dialing.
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

// dialAgentSocket checks ui/ and agent.sock without following symlinks,
// connects to the Unix domain socket, and verifies the listening peer's kernel
// UID directly on the connected fd (LOCAL_PEERCRED). Returns (nil, nil) when no
// console is listening (missing socket or ECONNREFUSED/ENOENT), or a
// refusal/failure error on tampering, loose permissions, peer UID mismatch, or
// other dial errors.
func (a *app) dialAgentSocket(timeout time.Duration) (net.Conn, error) {
	ok, err := a.checkAgentSocket()
	if err != nil || !ok {
		return nil, err
	}
	sock := unixSockAddr(a.agentSocketPath())
	c, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, out.FailErr("could not connect to web console: " + out.ErrText(err))
	}
	if err := verifyAgentPeerCred(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// readAgentLine reads one newline-delimited JSON reply from c up to maxBytes.
func readAgentLine(c net.Conn, maxBytes int64) ([]byte, error) {
	lr := io.LimitReader(c, maxBytes+1)
	line, err := bufio.NewReader(lr).ReadBytes('\n')
	if int64(len(line)) > maxBytes {
		clear(line)
		return nil, errAgentReplyTooLong
	}
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, err
	}
	if len(line) == 0 {
		return nil, io.EOF
	}
	return line, nil
}

// probeConsoleStatus queries {"action":"status"} over agent.sock.
// Returns:
//   - (_, false, err) on symlink/non-socket refusal or unexpected dial error
//   - (_, false, nil) when no console is listening
//   - (reply, true, nil) when the socket answered (resp.OK is false on malformed
//     or truncated replies so callers never mistake garbage for unlocked).
func (a *app) probeConsoleStatus() (agentStatusReply, bool, error) {
	c, err := a.dialAgentSocket(agentStatusTimeout)
	if err != nil || c == nil {
		return agentStatusReply{}, false, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("{\"action\":\"status\"}\n")); err != nil {
		return agentStatusReply{}, true, nil
	}
	line, err := readAgentLine(c, agentSmallReplyMax)
	if err != nil {
		return agentStatusReply{}, true, nil
	}
	defer clear(line)
	var resp agentStatusReply
	if err := json.Unmarshal(line, &resp); err != nil {
		return agentStatusReply{}, true, nil
	}
	return resp, true, nil
}

// consoleStatusUnlocked reports whether a console status reply indicates an
// initialized, unlocked vault whose vault_id matches the local vault.json.
func (a *app) consoleStatusUnlocked(st agentStatusReply) bool {
	if !st.OK || !st.Initialized || !st.Unlocked || st.VaultID == "" {
		return false
	}
	ok, err := a.vaultExists()
	if err != nil || !ok {
		return false
	}
	vf, err := a.vaultLoadHeader()
	if err != nil {
		return false
	}
	return vf.ID == st.VaultID
}

// requestConsoleBundle requests a least-privilege decrypted bundle from a
// running, unlocked web console via terminal approval on agent.sock.
//
// Return values:
//   - (bundle, false, nil): approved and decoded.
//   - (nil, true, nil): console is not running, is locked/uninitialized, or
//     closed during the wait — caller should fall back to passphrase unlock.
//   - (nil, false, err): explicit refusal, denial (CancelledErr), timeout
//     (LockedErr), busy (BusyErr), tampered socket path (RefusedErr), or
//     corrupt reply (FailErr) — caller must NOT fall back to passphrase.
func (a *app) requestConsoleBundle(req agentRequest) (*vault.Bundle, bool, error) {
	st, reachable, err := a.probeConsoleStatus()
	if err != nil {
		return nil, false, err
	}
	if !reachable || !a.consoleStatusUnlocked(st) {
		return nil, true, nil
	}

	req.Action = "request"
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, false, out.FailErr("could not encode console approval request: " + err.Error())
	}
	payload = append(payload, '\n')

	c, err := a.dialAgentSocket(agentStatusTimeout)
	if err != nil {
		return nil, false, err
	}
	if c == nil {
		return nil, true, nil
	}
	// Close the socket on return or on signal interruption (ctrl-C) so the
	// console immediately sees EOF and withdraws the pending approval. Record
	// interruption via an atomic flag so a SIGINT close never races into
	// fallback passphrase prompting (which could disable terminal ECHO after
	// exit hooks have already run).
	defer out.Scope()()
	var (
		closeOnce   sync.Once
		interrupted atomic.Bool
	)
	closeConn := func() { closeOnce.Do(func() { _ = c.Close() }) }
	defer closeConn()
	out.OnExit(func() {
		interrupted.Store(true)
		closeConn()
	})

	_ = c.SetWriteDeadline(time.Now().Add(agentLockTimeout))
	if _, err := c.Write(payload); err != nil {
		if interrupted.Load() {
			return nil, false, out.CancelledErr("cancelled")
		}
		return nil, true, nil
	}
	if !out.Porcelain {
		io.WriteString(out.Stderr, "Waiting for approval in the web console (60s timeout; ctrl-C to cancel)...\n")
	}

	_ = c.SetReadDeadline(time.Now().Add(agentRequestTimeout))
	line, err := readAgentLine(c, agentBundleReplyMax)
	closeConn()
	if err != nil {
		if interrupted.Load() {
			return nil, false, out.CancelledErr("cancelled")
		}
		if errors.Is(err, errAgentReplyTooLong) {
			return nil, false, out.FailErr("console approval reply exceeds maximum size")
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, false, out.LockedErr("console approval request timed out after 60s")
		}
		// EOF or connection reset if the console stopped mid-wait: fall back cleanly.
		return nil, true, nil
	}
	defer clear(line)

	var resp agentRequestReply
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, false, out.FailErr("invalid reply from web console")
	}
	if resp.OK {
		if resp.Bundle == nil {
			return nil, false, out.FailErr("console returned an empty vault bundle")
		}
		return resp.Bundle, false, nil
	}
	reason := strings.TrimSpace(resp.Reason)
	switch resp.Status {
	case "denied":
		return nil, false, out.CancelledErr("approval denied in web console")
	case "expired":
		return nil, false, out.LockedErr("console approval request timed out after 60s")
	case "locked", "uninitialized", "shutdown":
		return nil, true, nil
	case "busy":
		if reason == "" {
			reason = "too many pending approval requests in web console"
		}
		return nil, false, out.BusyErr(reason)
	case "refused":
		if reason == "" {
			reason = "console refused approval request"
		}
		return nil, false, out.RefusedErr(reason)
	default:
		if reason == "" {
			reason = "console approval request failed"
		}
		return nil, false, out.FailErr(reason)
	}
}
