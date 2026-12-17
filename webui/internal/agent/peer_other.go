//go:build !darwin

package agent

import (
	"errors"
	"net"
)

// InspectPeerCred is only implemented on Darwin (macOS); on other platforms it
// refuses all connections fail-closed unless a test injects Manager.Inspect.
func InspectPeerCred(conn *net.UnixConn) (int, uint32, error) {
	return 0, 0, errors.New("peer inspection is only supported on macOS")
}

// InspectPeer is only implemented on Darwin (macOS); on other platforms it
// refuses all connections fail-closed unless a test injects Manager.Inspect.
func InspectPeer(conn *net.UnixConn) (PeerInfo, error) {
	return PeerInfo{}, errors.New("peer inspection is only supported on macOS")
}
