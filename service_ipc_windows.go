//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/tailscale/go-winio"
)

// Protected DACL granting Generic All only to SYSTEM and the Administrators group
const startupPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// Variables rather than constants so tests can shorten them
var (
	// How long install-service waits for the service to report a login URL, ready state, or error
	startupWaitTimeout = 15 * time.Second

	// How long the service waits when connecting to the startup pipe created by install-service
	startupPipeDialTimeout = 2 * time.Second
)

// listenStartupPipe creates a Windows named pipe restricted to SYSTEM and Administrators
// go-winio opens the first instance exclusively, so another process cannot squat on the name
func listenStartupPipe(pipeName string) (net.Listener, error) {
	ln, err := winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: startupPipeSDDL,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create startup status pipe: %w", err)
	}

	return ln, nil
}

// dialStartupPipe connects the service to the ephemeral named pipe created by install-service
// DialPipeContext uses anonymous impersonation so the pipe server cannot impersonate LocalSystem
func dialStartupPipe(ctx context.Context, pipeName string) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, pipeName)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to startup status pipe: %w", err)
	}

	return conn, nil
}
