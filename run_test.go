package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRunStoppedDuringStartup verifies that being told to stop while the tunnel is still coming up ends run cleanly
// Otherwise stopping a service that is waiting for a login would exit the process as if it had failed, and the service manager would restart it
func TestRunStoppedDuringStartup(t *testing.T) {
	captureLogs(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := run(ctx, &Options{
		SocksAddr:  "127.0.0.1:0",
		Tailcat:    testToken(t),
		StateDir:   t.TempDir(),
		TailcatDNS: "127.0.0.1:53",
	})
	require.NoError(t, err)
}
