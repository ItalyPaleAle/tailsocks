package main

import (
	"context"
	"path/filepath"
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

// TestRunReturnsStartupErrors verifies that a failure to start comes back as an error, instead of exiting the process
// Exiting would keep the Windows service from telling the service manager how it stopped
func TestRunReturnsStartupErrors(t *testing.T) {
	captureLogs(t)

	tests := map[string]struct {
		opts    Options
		wantErr string
	}{
		"invalid port forward": {
			opts:    Options{SocksAddr: "127.0.0.1:0", TCPForwards: []string{"bogus"}},
			wantErr: "invalid --tcp port forward",
		},
		"missing password file": {
			opts:    Options{SocksAddr: "127.0.0.1:0", AuthPassword: "@" + filepath.Join(t.TempDir(), "missing.txt")},
			wantErr: "invalid --auth-password",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := run(t.Context(), &tc.opts)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
