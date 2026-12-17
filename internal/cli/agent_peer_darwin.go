//go:build darwin

package cli

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"

	"github.com/cbegin/vscbox/internal/out"
)

const (
	agentSolLocal      = 0 // SOL_LOCAL (<sys/un.h>)
	agentLocalPeerCred = 1 // LOCAL_PEERCRED (<sys/un.h>)
	agentXucredVersion = 0 // XUCRED_VERSION (<sys/ucred.h>)
)

// agentXucred matches Darwin's 76-byte struct xucred (<sys/ucred.h>).
type agentXucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	_       int16
	Groups  [16]uint32
}

func validateAgentXucred(cred agentXucred, credLen uint32, wantUID uint32) error {
	if credLen < uint32(unsafe.Offsetof(cred.Groups)) {
		return out.RefusedErr(fmt.Sprintf("console socket returned truncated peer credentials (%d bytes)", credLen))
	}
	if cred.Version != agentXucredVersion {
		return out.RefusedErr(fmt.Sprintf("console socket returned unsupported peer credential version %d", cred.Version))
	}
	if cred.UID != wantUID {
		return out.RefusedErr("console agent listener is not owned by the current user")
	}
	return nil
}

// verifyAgentPeerCred verifies directly on the connected Unix socket fd via
// LOCAL_PEERCRED that the listening console process runs under the caller's
// effective UID, closing any Lstat -> Dial TOCTOU window.
func verifyAgentPeerCred(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return out.RefusedErr("console agent connection is not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return out.RefusedErr("could not inspect console agent peer credentials: " + out.ErrText(err))
	}
	var (
		cred    agentXucred
		credLen uint32
		sockErr error
	)
	ctrlErr := raw.Control(func(fd uintptr) {
		credLen = uint32(unsafe.Sizeof(cred))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(agentSolLocal),
			uintptr(agentLocalPeerCred),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if ctrlErr != nil {
		return out.RefusedErr("could not inspect console agent peer credentials: " + out.ErrText(ctrlErr))
	}
	if sockErr != nil {
		return out.RefusedErr("could not verify console agent peer UID: " + out.ErrText(sockErr))
	}
	return validateAgentXucred(cred, credLen, uint32(os.Geteuid()))
}
