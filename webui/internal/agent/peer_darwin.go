//go:build darwin

package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

// macOS 64-bit kernel ABI constants and struct offsets for LOCAL_PEERCRED,
// LOCAL_PEERPID, LOCAL_PEERTOKEN, PROC_PIDPATHINFO, PROC_PIDUNIQIDENTIFIERINFO,
// KERN_PROC_PID, and KERN_PROCARGS2. Pure syscall so vscbox-ui stays
// CGO_ENABLED=0 and stdlib-only.
const (
	solLocal       = 0 // SOL_LOCAL (<sys/un.h>)
	localPeerCred  = 1 // LOCAL_PEERCRED (<sys/un.h>)
	localPeerPID   = 2 // LOCAL_PEERPID (<sys/un.h>)
	localPeerToken = 6 // LOCAL_PEERTOKEN (<sys/un.h>)

	ctlKern       = 1  // CTL_KERN (<sys/sysctl.h>)
	kernProc      = 14 // KERN_PROC (<sys/sysctl.h>)
	kernProcPID   = 1  // KERN_PROC_PID (<sys/sysctl.h>)
	kernProcArgs2 = 49 // KERN_PROCARGS2 (<sys/sysctl.h>)

	sysProcInfo                = 336  // SYS_proc_info (<sys/syscall.h>)
	procInfoCallPidInf         = 2    // PROC_INFO_CALL_PIDINFO (<sys/proc_info.h>)
	procPidPathInfo            = 11   // PROC_PIDPATHINFO (<sys/proc_info.h>)
	procPidPathMaxSize         = 4096 // PROC_PIDPATHINFO_MAXSIZE (<sys/proc_info.h>)
	procPidUniqIdentifierInfo  = 17   // PROC_PIDUNIQIDENTIFIERINFO (<sys/proc_info.h>)
	procUniqIdentifierInfoSize = 64   // sizeof(struct proc_uniqidentifierinfo)
	offUniqIDVersion           = 32   // offsetof(struct proc_uniqidentifierinfo, p_idversion)

	xucredVersion = 0 // XUCRED_VERSION (<sys/ucred.h>)

	kinfoProcSize    = 648 // sizeof(struct kinfo_proc) on 64-bit Darwin
	offProcPID       = 40  // offsetof(struct kinfo_proc, kp_proc.p_pid)
	offProcComm      = 243 // offsetof(struct kinfo_proc, kp_proc.p_comm)
	procCommLen      = 17  // MAXCOMLEN + 1
	offEProcUcredUID = 420 // offsetof(struct kinfo_proc, kp_eproc.e_ucred.cr_uid)
	offEProcPPID     = 560 // offsetof(struct kinfo_proc, kp_eproc.e_ppid)
	offEProcTDev     = 572 // offsetof(struct kinfo_proc, kp_eproc.e_tdev)

	maxPeerArgs    = 16
	maxPeerArgLen  = 256
	maxProcArgsBuf = 1024 * 1024 // matches macOS KERN_ARGMAX
)

// auditToken matches Darwin's 32-byte audit_token_t (<mach/message.h>):
// val[1]=euid, val[5]=pid, val[7]=pidversion.
type auditToken [8]uint32

func validateAuditToken(tok auditToken, tokLen uint32, wantPID int, wantUID uint32) (int32, error) {
	if tokLen != uint32(unsafe.Sizeof(tok)) {
		return 0, fmt.Errorf("unexpected audit_token_t size: %d bytes", tokLen)
	}
	if tok[1] != wantUID {
		return 0, ErrPeerUID
	}
	gotPID := int(int32(tok[5]))
	if gotPID <= 0 || (wantPID > 0 && gotPID != wantPID) {
		return 0, fmt.Errorf("audit token pid mismatch: got %d, want %d", gotPID, wantPID)
	}
	return int32(tok[7]), nil
}

// xucred matches Darwin's 76-byte struct xucred (<sys/ucred.h>).
type xucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	_       int16
	Groups  [16]uint32
}

func validateXucred(cred xucred, credLen uint32, wantUID uint32) error {
	if credLen < uint32(unsafe.Offsetof(cred.Groups)) {
		return fmt.Errorf("short xucred: %d bytes", credLen)
	}
	if cred.Version != xucredVersion {
		return fmt.Errorf("unsupported peer credential version %d", cred.Version)
	}
	if cred.UID != wantUID {
		return ErrPeerUID
	}
	return nil
}

// inspectPeerCredToken reads and verifies the peer's kernel PID, UID, and
// pidversion (LOCAL_PEERPID + LOCAL_PEERCRED + LOCAL_PEERTOKEN) with zero
// sysctl calls.
func inspectPeerCredToken(conn *net.UnixConn) (int, uint32, int32, error) {
	if conn == nil {
		return 0, 0, 0, errors.New("nil unix connection")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("peer syscall conn: %w", err)
	}
	var (
		pid     int
		cred    xucred
		credLen uint32
		tok     auditToken
		tokLen  uint32
		sockErr error
	)
	ctrlErr := raw.Control(func(fd uintptr) {
		pid, sockErr = syscall.GetsockoptInt(int(fd), solLocal, localPeerPID)
		if sockErr != nil {
			return
		}
		credLen = uint32(unsafe.Sizeof(cred))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(solLocal),
			uintptr(localPeerCred),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
			return
		}
		tokLen = uint32(unsafe.Sizeof(tok))
		_, _, errno = syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(solLocal),
			uintptr(localPeerToken),
			uintptr(unsafe.Pointer(&tok)),
			uintptr(unsafe.Pointer(&tokLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
			return
		}
	})
	if ctrlErr != nil {
		return 0, 0, 0, fmt.Errorf("peer control: %w", ctrlErr)
	}
	if sockErr != nil {
		return 0, 0, 0, fmt.Errorf("peer credentials: %w", sockErr)
	}
	wantUID := uint32(os.Geteuid())
	if err := validateXucred(cred, credLen, wantUID); err != nil {
		return 0, 0, 0, err
	}
	if pid <= 0 {
		return 0, 0, 0, fmt.Errorf("invalid peer pid %d", pid)
	}
	pidver, err := validateAuditToken(tok, tokLen, pid, wantUID)
	if err != nil {
		return 0, 0, 0, err
	}
	return pid, cred.UID, pidver, nil
}

// InspectPeerCred reads and verifies only the peer's kernel PID, UID, and
// audit token (LOCAL_PEERPID + LOCAL_PEERCRED + LOCAL_PEERTOKEN) with zero
// sysctl calls, used by fast status and lock actions.
func InspectPeerCred(conn *net.UnixConn) (int, uint32, error) {
	pid, uid, _, err := inspectPeerCredToken(conn)
	return pid, uid, err
}

// InspectPeer queries the Darwin kernel for the local process connected on
// conn. It refuses any connection whose kernel-reported UID does not match the
// console process's effective UID, whose PID is invalid, or whose PID was
// recycled between connect() and inspection (verified via LOCAL_PEERTOKEN
// pidversion + kinfo_proc cr_uid + PROC_PIDUNIQIDENTIFIERINFO).
func InspectPeer(conn *net.UnixConn) (PeerInfo, error) {
	pid, uid, pidver, err := inspectPeerCredToken(conn)
	if err != nil {
		return PeerInfo{}, err
	}

	comm, ppid, tty, err := sysctlProcInfo(pid, uid, true)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("inspect peer pid %d: %w", pid, err)
	}
	// Query the kernel's live p_textvp vnode path via PROC_PIDPATHINFO rather
	// than trusting KERN_PROCARGS2's execve-time path string (which can point
	// at a symlink swapped in after exec).
	exe, err := procPidPath(pid)
	if err != nil {
		if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			return PeerInfo{}, fmt.Errorf("inspect peer path %d: %w", pid, err)
		}
		exe = ""
	}
	_, argv, err := sysctlProcArgs2(pid)
	if err != nil {
		// SIP-protected binaries can reject KERN_PROCARGS2 even for the same
		// UID; keep kernel-verified PID/UID/Comm/PPID/TTY with empty argv.
		if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			return PeerInfo{}, fmt.Errorf("inspect peer args %d: %w", pid, err)
		}
		argv = []string{}
	}
	// Re-verify pidversion after fetching kinfo_proc, exe, and argv so that if
	// the connecting process exited and its PID was recycled before or during
	// inspection, we fail closed instead of displaying an unrelated process.
	gotVer, err := procPidVersion(pid)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("verify peer pidversion %d: %w", pid, err)
	}
	if gotVer != pidver {
		return PeerInfo{}, fmt.Errorf("peer pid %d recycled (pidversion %d != %d)", pid, gotVer, pidver)
	}

	info := PeerInfo{
		PID:  pid,
		UID:  uid,
		Exe:  exe,
		Comm: comm,
		Argv: argv,
		PPID: ppid,
		TTY:  tty,
	}
	if ppid > 0 {
		// Parent process may be owned by root (e.g. launchd / login), so do not
		// require its UID to match the peer's UID.
		if pComm, _, _, err := sysctlProcInfo(ppid, 0, false); err == nil {
			info.ParentComm = pComm
		}
		if pExe, err := procPidPath(ppid); err == nil {
			info.ParentExe = pExe
		}
	}
	return info, nil
}

func procPidVersion(pid int) (int32, error) {
	var buf [procUniqIdentifierInfoSize]byte
	r1, _, errno := syscall.Syscall6(
		sysProcInfo,
		procInfoCallPidInf,
		uintptr(pid),
		procPidUniqIdentifierInfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if errno != 0 {
		return 0, errno
	}
	if r1 < offUniqIDVersion+4 {
		return 0, fmt.Errorf("short proc_uniqidentifierinfo for pid %d (%d bytes)", pid, r1)
	}
	return int32(binary.LittleEndian.Uint32(buf[offUniqIDVersion : offUniqIDVersion+4])), nil
}

func procPidPath(pid int) (string, error) {
	buf := make([]byte, procPidPathMaxSize)
	_, _, errno := syscall.Syscall6(
		sysProcInfo,
		procInfoCallPidInf,
		uintptr(pid),
		procPidPathInfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if errno != 0 {
		return "", errno
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return strings.ToValidUTF8(string(buf), "\ufffd"), nil
}

func sysctlProcInfo(pid int, wantUID uint32, checkUID bool) (comm string, ppid int, tty string, err error) {
	mib := [4]int32{ctlKern, kernProc, kernProcPID, int32(pid)}
	buf := make([]byte, kinfoProcSize)
	n := uintptr(len(buf))
	_, _, errno := syscall.Syscall6(
		syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&n)),
		0,
		0,
	)
	if errno != 0 {
		return "", 0, "", errno
	}
	if n < kinfoProcSize {
		return "", 0, "", fmt.Errorf("short kinfo_proc for pid %d (%d bytes)", pid, n)
	}
	if n > uintptr(len(buf)) {
		n = uintptr(len(buf))
	}
	return parseKinfoProc(buf[:n], pid, wantUID, checkUID)
}

func parseKinfoProc(buf []byte, wantPID int, wantUID uint32, checkUID bool) (comm string, ppid int, tty string, err error) {
	if len(buf) < kinfoProcSize {
		return "", 0, "", fmt.Errorf("short kinfo_proc (%d bytes)", len(buf))
	}
	gotPID := int(int32(binary.LittleEndian.Uint32(buf[offProcPID : offProcPID+4])))
	if wantPID > 0 && gotPID != wantPID {
		return "", 0, "", fmt.Errorf("kinfo_proc pid mismatch: got %d, want %d", gotPID, wantPID)
	}
	if checkUID {
		gotUID := binary.LittleEndian.Uint32(buf[offEProcUcredUID : offEProcUcredUID+4])
		if gotUID != wantUID {
			return "", 0, "", ErrPeerUID
		}
	}
	commRaw := buf[offProcComm : offProcComm+procCommLen]
	if i := bytes.IndexByte(commRaw, 0); i >= 0 {
		commRaw = commRaw[:i]
	}
	ppid = int(int32(binary.LittleEndian.Uint32(buf[offEProcPPID : offEProcPPID+4])))
	tdev := int32(binary.LittleEndian.Uint32(buf[offEProcTDev : offEProcTDev+4]))
	return strings.ToValidUTF8(string(commRaw), "\ufffd"), ppid, formatTTY(tdev), nil
}

func formatTTY(tdev int32) string {
	if tdev == -1 {
		return "none"
	}
	u := uint32(tdev)
	major := (u >> 24) & 0xff
	minor := u & 0xffffff
	if major == 16 {
		return fmt.Sprintf("ttys%03d", minor)
	}
	return fmt.Sprintf("tty(%d,%d)", major, minor)
}

func sysctlProcArgs2(pid int) (exe string, argv []string, err error) {
	mib := [3]int32{ctlKern, kernProcArgs2, int32(pid)}
	var size uintptr
	_, _, errno := syscall.Syscall6(
		syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		0,
	)
	if errno != 0 {
		return "", nil, errno
	}
	if size < 4 {
		return "", nil, fmt.Errorf("empty KERN_PROCARGS2 for pid %d", pid)
	}
	if size > maxProcArgsBuf {
		size = maxProcArgsBuf
	}
	// Allocate slightly above the probed size in case args grew slightly, and
	// retry up to 3 times on ENOMEM within maxProcArgsBuf.
	bufSize := size + 256
	if bufSize > maxProcArgsBuf {
		bufSize = maxProcArgsBuf
	}
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, bufSize)
		n := uintptr(len(buf))
		_, _, errno = syscall.Syscall6(
			syscall.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])),
			uintptr(len(mib)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&n)),
			0,
			0,
		)
		if errno == syscall.ENOMEM && bufSize < maxProcArgsBuf {
			clear(buf)
			bufSize *= 2
			if bufSize > maxProcArgsBuf {
				bufSize = maxProcArgsBuf
			}
			continue
		}
		if errno != 0 {
			clear(buf)
			return "", nil, errno
		}
		if n > uintptr(len(buf)) {
			n = uintptr(len(buf))
		}
		exe, argv, err = parseProcArgs2(buf[:n])
		clear(buf)
		return exe, argv, err
	}
	return "", nil, syscall.ENOMEM
}

// parseProcArgs2 extracts the executable path and up to maxPeerArgs arguments
// from a KERN_PROCARGS2 buffer. It strictly stops at argc so environment
// variables (envp) following argv are never read or exposed.
func parseProcArgs2(buf []byte) (string, []string, error) {
	if len(buf) < 4 {
		return "", nil, errors.New("short KERN_PROCARGS2 buffer")
	}
	argcSigned := int32(binary.LittleEndian.Uint32(buf[0:4]))
	if argcSigned < 0 {
		return "", nil, fmt.Errorf("negative argc %d", argcSigned)
	}
	argc := int(argcSigned)

	exeEnd := bytes.IndexByte(buf[4:], 0)
	if exeEnd < 0 {
		return "", nil, errors.New("unterminated executable path in KERN_PROCARGS2")
	}
	exe := strings.ToValidUTF8(string(buf[4:4+exeEnd]), "\ufffd")
	pos := 4 + exeEnd + 1

	// Skip ONLY the 8-byte alignment NUL padding between exec_path and argv[0].
	// Skipping NULs unconditionally would skip past an empty argv[0] ("") and
	// read envp[0] into argv.
	alignEnd := 4 + ((exeEnd + 1 + 7) &^ 7)
	for pos < alignEnd && pos < len(buf) && buf[pos] == 0 {
		pos++
	}

	limit := argc
	if limit > maxPeerArgs {
		limit = maxPeerArgs
	}
	argv := make([]string, 0, limit)
	for i := 0; i < limit && pos < len(buf); i++ {
		end := bytes.IndexByte(buf[pos:], 0)
		if end < 0 {
			break
		}
		argv = append(argv, truncateArg(buf[pos:pos+end]))
		pos += end + 1
	}
	return exe, argv, nil
}

func truncateArg(raw []byte) string {
	if len(raw) > maxPeerArgLen {
		raw = raw[:maxPeerArgLen]
		// Trim only a trailing incomplete UTF-8 rune split by the byte cap;
		// inspect at most the last 3 bytes (a 4-byte rune has at most 3 bytes
		// when cut) so earlier invalid UTF-8 never causes valid trailing bytes
		// to be dropped.
		for back := 1; back <= 3 && back <= len(raw); back++ {
			i := len(raw) - back
			if utf8.RuneStart(raw[i]) {
				if !utf8.FullRune(raw[i:]) {
					raw = raw[:i]
				}
				break
			}
		}
	}
	return strings.ToValidUTF8(string(raw), "\ufffd")
}
