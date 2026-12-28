//go:build windows

package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/go-winio"
)

const (
	// Ephemeral named pipe prefix for install-service startup status
	startupPipePrefix = `\\.\pipe\tailsocks-install-`

	startupPipeTokenBytes = 16
	startupPipeTokenLen   = startupPipeTokenBytes * 2

	// Transient StartService argument so the installed ImagePath stays unchanged
	startupPipeArgPrefix = "--startup-pipe="

	startupEventRunning = "running"
	startupEventAuthURL = "auth_url"
	startupEventError   = "error"

	// Protected DACL granting full access only to SYSTEM and Administrators
	startupPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

	maxStartupEventBytes = 64 * 1024
)

// Variables rather than constants so tests can shorten them
var (
	startupWaitTimeout      = 15 * time.Second
	startupPipeDialTimeout  = 2 * time.Second
	startupPipeWriteTimeout = 2 * time.Second
)

var errStartupPipeClosed = errors.New("the service closed the startup channel without reporting status")

// startupStatusEvent is a JSON status event sent over the startup pipe
type startupStatusEvent struct {
	Type    string `json:"type"`
	AuthURL string `json:"authUrl,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (e startupStatusEvent) validate() error {
	switch e.Type {
	case startupEventRunning:
		return nil
	case startupEventAuthURL:
		if strings.TrimSpace(e.AuthURL) == "" {
			return errors.New("startup auth_url event is missing a login URL")
		}
		return nil
	case startupEventError:
		if strings.TrimSpace(e.Error) == "" {
			return errors.New("startup error event is missing an error message")
		}
		return nil
	default:
		return fmt.Errorf("unknown startup status event type %q", e.Type)
	}
}

// generateStartupPipeName returns a random named pipe path
func generateStartupPipeName() (string, error) {
	var raw [startupPipeTokenBytes]byte
	_, err := rand.Read(raw[:])
	if err != nil {
		return "", fmt.Errorf("failed to generate startup pipe name: %w", err)
	}

	return startupPipePrefix + hex.EncodeToString(raw[:]), nil
}

// isValidStartupPipeName prevents the LocalSystem service from dialing an arbitrary path passed via StartService
func isValidStartupPipeName(name string) bool {
	suffix, ok := strings.CutPrefix(name, startupPipePrefix)
	if !ok || len(suffix) != startupPipeTokenLen {
		return false
	}

	for i := range len(suffix) {
		c := suffix[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		if !isDigit && !isHexLower {
			return false
		}
	}

	return true
}

// parseStartupPipeArg extracts a validated startup pipe path from svc.Handler.Execute args (skipping args[0], the service name)
func parseStartupPipeArg(args []string) string {
	if len(args) < 2 {
		return ""
	}

	for _, arg := range args[1:] {
		pipeName, ok := strings.CutPrefix(arg, startupPipeArgPrefix)
		if ok && isValidStartupPipeName(pipeName) {
			return pipeName
		}
	}

	return ""
}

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

// dialStartupPipe connects to the startup pipe using anonymous impersonation so the server cannot impersonate LocalSystem
func dialStartupPipe(ctx context.Context, pipeName string) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, pipeName)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to startup status pipe: %w", err)
	}

	return conn, nil
}

// waitForStartupEvent reads one status event from ln or returns on ctx cancellation
func waitForStartupEvent(ctx context.Context, ln net.Listener) (startupStatusEvent, error) {
	var (
		mu         sync.Mutex
		activeConn net.Conn
		canceled   bool
	)

	// Close listener and active connection to unblock Accept/Read on cancellation
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			mu.Lock()
			canceled = true
			conn := activeConn
			mu.Unlock()
			_ = ln.Close()
			if conn != nil {
				_ = conn.Close()
			}
		case <-done:
		}
	}()

	conn, err := ln.Accept()
	if err != nil {
		ctxErr := ctx.Err()
		if ctxErr != nil {
			return startupStatusEvent{}, fmt.Errorf("waiting for startup status: %w", ctxErr)
		}
		return startupStatusEvent{}, fmt.Errorf("failed to accept startup status connection: %w", err)
	}

	mu.Lock()
	if canceled {
		mu.Unlock()
		_ = conn.Close()
		return startupStatusEvent{}, fmt.Errorf("waiting for startup status: %w", ctx.Err())
	}
	activeConn = conn
	mu.Unlock()
	defer func() {
		_ = conn.Close()
	}()

	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = conn.SetReadDeadline(deadline)
	}

	var ev startupStatusEvent
	dec := json.NewDecoder(io.LimitReader(conn, maxStartupEventBytes))
	err = dec.Decode(&ev)
	if err != nil {
		ctxErr := ctx.Err()
		if ctxErr != nil {
			return startupStatusEvent{}, fmt.Errorf("waiting for startup status: %w", ctxErr)
		}
		if errors.Is(err, io.EOF) {
			return startupStatusEvent{}, errStartupPipeClosed
		}
		return startupStatusEvent{}, fmt.Errorf("failed to decode startup status event: %w", err)
	}

	err = ev.validate()
	if err != nil {
		return startupStatusEvent{}, err
	}

	return ev, nil
}

// startupEventReporter sends at most one startup status event over the pipe
type startupEventReporter struct {
	mu   sync.Mutex
	conn net.Conn
	done bool
}

func newStartupEventReporter(conn net.Conn) *startupEventReporter {
	if conn == nil {
		return nil
	}

	return &startupEventReporter{
		conn: conn,
	}
}

// report sends ev at most once and closes the pipe
// Write errors are ignored because install-service may have already exited
func (r *startupEventReporter) report(ev startupStatusEvent) {
	if r == nil {
		return
	}

	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	r.done = true
	conn := r.conn
	r.conn = nil
	r.mu.Unlock()

	if conn == nil {
		return
	}
	defer func() {
		_ = conn.Close()
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(startupPipeWriteTimeout))
	err := json.NewEncoder(conn).Encode(ev)
	if err != nil {
		slog.Debug("Failed to write startup status event", "error", err)
	}
}

func (r *startupEventReporter) close() {
	if r == nil {
		return
	}

	r.mu.Lock()
	r.done = true
	conn := r.conn
	r.conn = nil
	r.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
}

func formatInstallServiceResult(exeName string, logFile string, tailcatMode bool, ev startupStatusEvent, waitErr error) (string, error) {
	eventLogCmd := serviceEventLogCommand(serviceEventLogSource)
	logMsg := serviceLogMessage(logFile, tailcatMode)
	removeLine := fmt.Sprintf("To remove it, run '%s %s' from an administrator terminal", exeName, UninstallCommand)

	if waitErr != nil {
		switch {
		case errors.Is(waitErr, context.DeadlineExceeded):
			hint := "If login is required, check the Windows Application Event Log for the login URL:"
			if tailcatMode {
				hint = "Check the Windows Application Event Log for startup status:"
			}

			return fmt.Sprintf(
				"Installed and started the %s service\nTimed out waiting for startup status; the service is still starting in the background.\n%s\n  %s\n%s\n%s\n",
				serviceEventLogSource, hint, eventLogCmd, logMsg, removeLine,
			), nil

		case errors.Is(waitErr, context.Canceled):
			return fmt.Sprintf(
				"Installed and started the %s service\nStopped waiting for startup status; the service is continuing to start in the background.\nView service events with:\n  %s\n%s\n%s\n",
				serviceEventLogSource, eventLogCmd, logMsg, removeLine,
			), nil

		case errors.Is(waitErr, errStartupPipeClosed):
			return "", fmt.Errorf(
				"the %s service was installed, but it stopped unexpectedly during startup (%s; check the Windows Application Event Log with: %s)",
				serviceEventLogSource, serviceLogHint(logFile), eventLogCmd,
			)

		default:
			return fmt.Sprintf(
				"Installed and started the %s service\nCould not read live startup status (%v).\nView service events with:\n  %s\n%s\n%s\n",
				serviceEventLogSource, waitErr, eventLogCmd, logMsg, removeLine,
			), nil
		}
	}

	switch ev.Type {
	case startupEventAuthURL:
		return fmt.Sprintf(
			"Installed and started the %s service\n\nInteractive Tailscale login is required. Open this URL in a browser to authenticate:\n  %s\n\nThe service will connect automatically once login is complete.\n%s\nView service events (including future re-authentication notices) with:\n  %s\n%s\n",
			serviceEventLogSource, ev.AuthURL, logMsg, eventLogCmd, removeLine,
		), nil

	case startupEventRunning:
		return fmt.Sprintf(
			"Installed and started the %s service\nThe service is running and connected.\n%s\nView service events with:\n  %s\n%s\n",
			serviceEventLogSource, logMsg, eventLogCmd, removeLine,
		), nil

	case startupEventError:
		return "", fmt.Errorf(
			"the %s service was installed, but it failed to start: %s (%s; check the Windows Application Event Log with: %s)",
			serviceEventLogSource, ev.Error, serviceLogHint(logFile), eventLogCmd,
		)

	default:
		return "", fmt.Errorf("unexpected startup status event %q", ev.Type)
	}
}

func serviceLogHint(logFile string) string {
	if logFile == "" {
		return "no --log-file is set"
	}

	return "log file: " + logFile
}
