//go:build !darwin

package cli

import (
	"net"

	"github.com/cbegin/vscbox/internal/out"
)

func verifyAgentPeerCred(c net.Conn) error {
	return out.RefusedErr("console agent peer verification is only supported on macOS")
}
