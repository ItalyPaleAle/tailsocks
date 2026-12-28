//go:build windows

package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGenerateAndValidateStartupPipeName verifies ephemeral pipe name generation and strict validation
func TestGenerateAndValidateStartupPipeName(t *testing.T) {
	first, err := generateStartupPipeName()
	require.NoError(t, err)

	second, err := generateStartupPipeName()
	require.NoError(t, err)

	assert.NotEqual(t, first, second)
	assert.True(t, strings.HasPrefix(first, startupPipePrefix))
	assert.True(t, isValidStartupPipeName(first))
	assert.True(t, isValidStartupPipeName(second))

	invalid := []string{
		"",
		startupPipePrefix,
		startupPipePrefix + "1234",
		startupPipePrefix + strings.Repeat("A", startupPipeTokenLen),
		startupPipePrefix + strings.Repeat("g", startupPipeTokenLen),
		startupPipePrefix + strings.Repeat("a", startupPipeTokenLen-1),
		startupPipePrefix + strings.Repeat("a", startupPipeTokenLen+1),
		`\\evil-host\pipe\tailsocks-install-` + strings.Repeat("a", startupPipeTokenLen),
		`\\.\pipe\unrelated-` + strings.Repeat("a", startupPipeTokenLen),
		startupPipePrefix + `..\` + strings.Repeat("a", startupPipeTokenLen-3),
	}
	for _, candidate := range invalid {
		assert.False(t, isValidStartupPipeName(candidate), "expected %q to be rejected", candidate)
	}
}

// TestParseStartupPipeArg verifies that only valid startup pipe arguments after the service name are accepted
func TestParseStartupPipeArg(t *testing.T) {
	validPipe, err := generateStartupPipeName()
	require.NoError(t, err)

	assert.Empty(t, parseStartupPipeArg(nil))
	assert.Empty(t, parseStartupPipeArg([]string{"tailsocks"}))
	assert.Empty(t, parseStartupPipeArg([]string{startupPipeArgPrefix + validPipe}))
	assert.Empty(t, parseStartupPipeArg([]string{"tailsocks", startupPipeArgPrefix + `\\.\pipe\invalid`}))
	assert.Equal(t, validPipe, parseStartupPipeArg([]string{"tailsocks", "--other", startupPipeArgPrefix + validPipe}))
}

// newTestLoopbackListener creates a local TCP listener to exercise startup IPC logic on every OS
func newTestLoopbackListener(t *testing.T) net.Listener {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = ln.Close()
	})

	return ln
}

// dialTestLoopback connects to ln using a bounded context
func dialTestLoopback(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	require.NoError(t, err)

	return conn
}

// TestStartupEventIPCRoundTrip verifies sending auth_url, running, and error events from reporter to listener
func TestStartupEventIPCRoundTrip(t *testing.T) {
	tests := map[string]startupStatusEvent{
		"auth url": {
			Type:    startupEventAuthURL,
			AuthURL: "https://login.tailscale.com/a/example123",
		},
		"running": {
			Type: startupEventRunning,
		},
		"error": {
			Type:  startupEventError,
			Error: "failed to bind SOCKS5 proxy",
		},
	}

	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			ln := newTestLoopbackListener(t)

			errCh := make(chan error, 1)
			go func() {
				var d net.Dialer
				conn, dialErr := d.DialContext(t.Context(), "tcp", ln.Addr().String())
				if dialErr != nil {
					errCh <- dialErr
					return
				}

				reporter := newStartupEventReporter(conn)
				reporter.report(want)
				// A second report must be ignored without writing again or panicking
				reporter.report(startupStatusEvent{Type: startupEventError, Error: "ignored"})
				reporter.close()
				errCh <- nil
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			got, err := waitForStartupEvent(ctx, ln)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			dialErr := <-errCh
			require.NoError(t, dialErr)
		})
	}
}

// TestWaitForStartupEventErrors verifies timeout, cancellation, EOF, and malformed payload handling
func TestWaitForStartupEventErrors(t *testing.T) {
	t.Run("timeout before connect", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()

		_, err := waitForStartupEvent(ctx, ln)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("timeout after connect", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		client := dialTestLoopback(t, ln)
		t.Cleanup(func() {
			_ = client.Close()
		})

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()

		_, err := waitForStartupEvent(ctx, ln)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("canceled by caller", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(25*time.Millisecond, cancel)

		_, err := waitForStartupEvent(ctx, ln)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("closed without event", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		client := dialTestLoopback(t, ln)
		err := client.Close()
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		_, err = waitForStartupEvent(ctx, ln)
		require.ErrorIs(t, err, errStartupPipeClosed)
	})

	t.Run("invalid event payload", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		client := dialTestLoopback(t, ln)
		err := json.NewEncoder(client).Encode(startupStatusEvent{Type: startupEventAuthURL})
		require.NoError(t, err)
		err = client.Close()
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		_, err = waitForStartupEvent(ctx, ln)
		require.ErrorContains(t, err, "missing a login URL")
	})
}

// TestFormatInstallServiceResult verifies console output and error messages for every startup outcome
func TestFormatInstallServiceResult(t *testing.T) {
	t.Run("auth url printed to console", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{
			Type:    startupEventAuthURL,
			AuthURL: "https://login.tailscale.com/a/abc123",
		}, nil)
		require.NoError(t, err)
		assert.Contains(t, out, "Installed and started the tailsocks service")
		assert.Contains(t, out, "https://login.tailscale.com/a/abc123")
		assert.Contains(t, out, "Get-WinEvent")
		assert.Contains(t, out, "Logs are not written to a file")
		assert.Contains(t, out, "tailsocks.exe uninstall-service")
	})

	t.Run("already running", func(t *testing.T) {
		out, err := formatInstallServiceResult("custom-tailsocks.exe", `C:\ProgramData\tailsocks\tailsocks.log`, false, startupStatusEvent{
			Type: startupEventRunning,
		}, nil)
		require.NoError(t, err)
		assert.Contains(t, out, "The service is running and connected.")
		assert.Contains(t, out, `Logs are written to C:\ProgramData\tailsocks\tailsocks.log`)
		assert.Contains(t, out, "Get-WinEvent")
		assert.Contains(t, out, "custom-tailsocks.exe uninstall-service")
	})

	t.Run("startup error", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{
			Type:  startupEventError,
			Error: "invalid exit node",
		}, nil)
		require.Error(t, err)
		assert.Empty(t, out)
		assert.Contains(t, err.Error(), "failed to start: invalid exit node")
		assert.Contains(t, err.Error(), "Get-WinEvent")
	})

	t.Run("timeout tailnet mode", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{}, context.DeadlineExceeded)
		require.NoError(t, err)
		assert.Contains(t, out, "Timed out waiting for startup status")
		assert.Contains(t, out, "login URL")
		assert.Contains(t, out, "Get-WinEvent")
		assert.Contains(t, out, "Logs are not written to a file")
	})

	t.Run("timeout tailcat mode", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", true, startupStatusEvent{}, context.DeadlineExceeded)
		require.NoError(t, err)
		assert.Contains(t, out, "Timed out waiting for startup status")
		assert.NotContains(t, out, "login URL")
		assert.Contains(t, out, "Get-WinEvent")
	})

	t.Run("canceled by user", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{}, context.Canceled)
		require.NoError(t, err)
		assert.Contains(t, out, "Stopped waiting for startup status")
		assert.Contains(t, out, "Get-WinEvent")
	})

	t.Run("pipe closed unexpectedly", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{}, errStartupPipeClosed)
		require.Error(t, err)
		assert.Empty(t, out)
		assert.Contains(t, err.Error(), "stopped unexpectedly during startup")
		assert.Contains(t, err.Error(), "Get-WinEvent")
	})

	t.Run("pipe setup fallback", func(t *testing.T) {
		out, err := formatInstallServiceResult("tailsocks.exe", "", false, startupStatusEvent{}, errors.New("pipe unavailable"))
		require.NoError(t, err)
		assert.Contains(t, out, "Could not read live startup status")
		assert.Contains(t, out, "Get-WinEvent")
	})
}

// TestListenAndDialStartupPipe verifies that a real Windows named pipe with the SYSTEM/Administrators SDDL rejects duplicate instances and delivers startup events
func TestListenAndDialStartupPipe(t *testing.T) {
	pipeName, err := generateStartupPipeName()
	require.NoError(t, err)

	ln, err := listenStartupPipe(pipeName)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = ln.Close()
	})

	// A second listener on the same pipe name must fail because the first instance is opened exclusively
	_, err = listenStartupPipe(pipeName)
	require.Error(t, err)

	want := startupStatusEvent{
		Type:    startupEventAuthURL,
		AuthURL: "https://login.tailscale.com/a/winpipe-test",
	}

	dialErrCh := make(chan error, 1)
	go func() {
		dialCtx, cancelDial := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelDial()

		conn, dialErr := dialStartupPipe(dialCtx, pipeName)
		if dialErr != nil {
			dialErrCh <- dialErr
			return
		}

		reporter := newStartupEventReporter(conn)
		reporter.report(want)
		dialErrCh <- nil
	}()

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWait()

	got, err := waitForStartupEvent(waitCtx, ln)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	dialErr := <-dialErrCh
	require.NoError(t, dialErr)
}
