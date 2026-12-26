//go:build windows

package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
