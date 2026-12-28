package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

const (
	testMagicDNSSuffix = "tail1234.ts.net"
	testExitNodeName   = "linode"
)

var (
	testSelfIP     = netip.MustParseAddr("100.64.0.1")
	testExitNodeIP = netip.MustParseAddr("100.67.130.103")
	testLaptopIP   = netip.MustParseAddr("100.64.0.9")
)

// fakeExitNodeClient is an exitNodeClient that hands out canned statuses and records what setExitNodePrefs does with it
type fakeExitNodeClient struct {
	prefs *ipn.Prefs
	// One status is returned per call, and the last one repeats once they run out
	statuses    []*ipnstate.Status
	statusCalls int
	edits       []*ipn.MaskedPrefs
}

func (c *fakeExitNodeClient) GetPrefs(_ context.Context) (*ipn.Prefs, error) {
	return c.prefs, nil
}

func (c *fakeExitNodeClient) Status(_ context.Context) (*ipnstate.Status, error) {
	status := c.statuses[min(c.statusCalls, len(c.statuses)-1)]
	c.statusCalls++

	return status, nil
}

func (c *fakeExitNodeClient) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	c.edits = append(c.edits, mp)

	return &mp.Prefs, nil
}

// testStatus returns the status of a running node that has the given peers
// Without peers it is what tsnet's Up can leave behind when it returns before the peer list has arrived
func testStatus(peers ...*ipnstate.PeerStatus) *ipnstate.Status {
	st := &ipnstate.Status{
		BackendState: "Running",
		TailscaleIPs: []netip.Addr{testSelfIP},
		// SetExitNodeIP still trims a peer's name to its base name with this legacy field, which the daemon still fills in
		MagicDNSSuffix: testMagicDNSSuffix, //nolint:staticcheck
		Peer:           map[key.NodePublic]*ipnstate.PeerStatus{},
	}
	for _, p := range peers {
		st.Peer[key.NewNode().Public()] = p
	}

	return st
}

// testPeer returns a peer of the fake tailnet
func testPeer(name string, ip netip.Addr, exitNode bool) *ipnstate.PeerStatus {
	return &ipnstate.PeerStatus{
		DNSName:        name + "." + testMagicDNSSuffix + ".",
		TailscaleIPs:   []netip.Addr{ip},
		ExitNodeOption: exitNode,
	}
}

// shortenExitNodeWait overrides how often and for how long setExitNodePrefs polls for the exit node, and restores the defaults when the test ends
func shortenExitNodeWait(t *testing.T, interval time.Duration, timeout time.Duration) {
	t.Helper()

	prevInterval := exitNodePollInterval
	prevTimeout := exitNodePollTimeout
	exitNodePollInterval = interval
	exitNodePollTimeout = timeout
	t.Cleanup(func() {
		exitNodePollInterval = prevInterval
		exitNodePollTimeout = prevTimeout
	})
}

// collectLogs gathers slog output for the duration of the test
func collectLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	buf := &bytes.Buffer{}
	prev := slog.Default()
	// slog.SetDefault also redirects the log package, and restoring the previous slog default does not undo that
	prevOut, prevFlags := log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	return buf
}

// TestSetExitNodePrefsWaitsForPeerList verifies that an exit node which cannot be resolved yet is retried until the peer list arrives, and is then configured as if it had been there from the start
// tsnet's Up can return before the peer list does, and startup used to fail with "cannot resolve exit node by hostname while Tailscale is starting up" or "no node found in netmap with IP"
func TestSetExitNodePrefsWaitsForPeerList(t *testing.T) {
	tests := []struct {
		name     string
		selector string
	}{
		{name: "MagicDNS name", selector: testExitNodeName},
		{name: "Tailscale IP", selector: testExitNodeIP.String()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shortenExitNodeWait(t, time.Millisecond, 30*time.Second)
			logs := collectLogs(t)

			client := &fakeExitNodeClient{
				// A leftover exit node must not get in the way of the new one
				prefs: &ipn.Prefs{ExitNodeID: "nStale"},
				// The peer list is missing for the first three polls
				statuses: []*ipnstate.Status{
					testStatus(),
					testStatus(),
					testStatus(),
					testStatus(testPeer("laptop", testLaptopIP, false), testPeer(testExitNodeName, testExitNodeIP, true)),
				},
			}

			err := setExitNodePrefs(t.Context(), client, tt.selector, true)
			require.NoError(t, err)

			assert.Equal(t, 4, client.statusCalls)

			require.Len(t, client.edits, 1)
			mp := client.edits[0]
			assert.Equal(t, testExitNodeIP, mp.ExitNodeIP)
			assert.Empty(t, mp.ExitNodeID)
			assert.True(t, mp.WantRunning)
			assert.True(t, mp.ExitNodeAllowLANAccess)
			assert.True(t, mp.WantRunningSet)
			assert.True(t, mp.ExitNodeIPSet)
			assert.True(t, mp.ExitNodeIDSet)
			assert.True(t, mp.ExitNodeAllowLANAccessSet)

			// Waiting is announced once, not on every poll
			assert.Equal(t, 1, strings.Count(logs.String(), "Waiting for the tailnet peer list before setting the exit node"))
		})
	}
}

// TestSetExitNodePrefsFailsFastWithPeerList verifies that a selector which does not resolve is reported at once when the peer list is already there, instead of being waited for
func TestSetExitNodePrefsFailsFastWithPeerList(t *testing.T) {
	tests := []struct {
		name     string
		selector string
	}{
		{name: "unknown MagicDNS name", selector: "missing"},
		{name: "unknown Tailscale IP", selector: "100.64.0.99"},
		{name: "peer that is not an exit node", selector: "laptop"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A wait would outlast the context, which turns a wrongly waiting implementation into a failure instead of a hang
			shortenExitNodeWait(t, time.Hour, time.Hour)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			client := &fakeExitNodeClient{
				prefs: &ipn.Prefs{},
				statuses: []*ipnstate.Status{
					testStatus(testPeer("laptop", testLaptopIP, false), testPeer(testExitNodeName, testExitNodeIP, true)),
				},
			}

			err := setExitNodePrefs(ctx, client, tt.selector, false)
			require.ErrorContains(t, err, fmt.Sprintf("SetExitNodeIP(%q)", tt.selector))
			assert.NotContains(t, err.Error(), "peer list")

			assert.Equal(t, 1, client.statusCalls)
			assert.Empty(t, client.edits)
		})
	}
}

// TestSetExitNodePrefsTimesOutWithoutPeerList verifies that the wait is bounded, and that the error says so and keeps the last failure to resolve the exit node
func TestSetExitNodePrefsTimesOutWithoutPeerList(t *testing.T) {
	const timeout = 50 * time.Millisecond
	shortenExitNodeWait(t, time.Millisecond, timeout)

	client := &fakeExitNodeClient{
		prefs:    &ipn.Prefs{},
		statuses: []*ipnstate.Status{testStatus()},
	}

	start := time.Now()
	err := setExitNodePrefs(t.Context(), client, testExitNodeName, false)
	elapsed := time.Since(start)

	require.ErrorContains(t, err, "timed out waiting for the tailnet peer list")
	assert.GreaterOrEqual(t, elapsed, timeout)
	assert.Greater(t, client.statusCalls, 1)
	assert.Empty(t, client.edits)

	// The failure from the last poll is wrapped, and it is not the timeout itself
	cause := errors.Unwrap(err)
	require.Error(t, cause)
	require.ErrorContains(t, cause, fmt.Sprintf("SetExitNodeIP(%q)", testExitNodeName))
	assert.NotContains(t, cause.Error(), "timed out")
}

// TestSetExitNodePrefsStopsWhenCanceled verifies that cancelling the caller's context ends the wait early, and that it is reported as a cancellation rather than as a timeout
func TestSetExitNodePrefsStopsWhenCanceled(t *testing.T) {
	shortenExitNodeWait(t, time.Millisecond, time.Hour)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(20*time.Millisecond, cancel)

	client := &fakeExitNodeClient{
		prefs:    &ipn.Prefs{},
		statuses: []*ipnstate.Status{testStatus()},
	}

	err := setExitNodePrefs(ctx, client, testExitNodeName, false)

	require.ErrorIs(t, err, context.Canceled)
	assert.NotContains(t, err.Error(), "timed out")
	assert.Empty(t, client.edits)
}

// TestNewServiceConfig verifies that the Windows service gets the flags it checks, and that the ones install-service adds at the end win over those the user passed
func TestNewServiceConfig(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")

	t.Run("tailnet mode", func(t *testing.T) {
		opts, err := parseArgs(t,
			"-x", "home-server", "-s", "state", "--log-file", "tailsocks.log", "--auth-password", "@state/password.txt", "--authkey", "tskey-auth-secret",
			"--state-dir="+stateDir, "--log-file="+filepath.Join(stateDir, "tailsocks.log"), "--auth-password=@"+filepath.Join(stateDir, "password.txt"),
		)
		require.NoError(t, err)

		cfg := newServiceConfig(opts)
		assert.Equal(t, stateDir, cfg.StateDir)
		assert.Equal(t, filepath.Join(stateDir, "tailsocks.log"), cfg.LogFile)
		assert.Equal(t, "@"+filepath.Join(stateDir, "password.txt"), cfg.AuthPassword)
		assert.Equal(t, "tskey-auth-secret", cfg.AuthKey)
		assert.False(t, cfg.OAuth2)
		assert.Empty(t, cfg.Tailcat)
	})

	t.Run("oauth2", func(t *testing.T) {
		opts, err := parseArgs(t, "-x", "home-server", "--oauth2")
		require.NoError(t, err)

		cfg := newServiceConfig(opts)
		assert.True(t, cfg.OAuth2)
		assert.Empty(t, cfg.AuthKey)
	})

	t.Run("tailcat mode", func(t *testing.T) {
		opts, err := parseArgs(t, "--experimental-tailcat", "@token.txt", "--tailcat-key", "key.json")
		require.NoError(t, err)

		cfg := newServiceConfig(opts)
		assert.Equal(t, "@token.txt", cfg.Tailcat)
		assert.Equal(t, "key.json", cfg.TailcatKey)
		assert.Equal(t, tailcatTokenEnvVar, cfg.TailcatTokenEnvVar)
		assert.Empty(t, cfg.LogFile)
	})
}

// TestNewServiceConfigChecks verifies that install-service finds out about bad flags and missing files before it installs a service that could not start
func TestNewServiceConfigChecks(t *testing.T) {
	missing := "@" + filepath.Join(t.TempDir(), "missing.txt")

	tests := map[string]struct {
		opts         Options
		wantFlagsErr string
		wantFilesErr string
	}{
		"nothing to report":     {opts: Options{TCPForwards: []string{"127.0.0.1:8080=example.com:80"}}},
		"invalid port forward":  {opts: Options{TCPForwards: []string{"bogus"}}, wantFlagsErr: "bogus"},
		"missing password file": {opts: Options{AuthPassword: missing}, wantFilesErr: "failed to read --auth-password"},
		"missing token file":    {opts: Options{Tailcat: missing}, wantFilesErr: "failed to read the tailcat token"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := newServiceConfig(&tc.opts)

			err := cfg.CheckFlags()
			if tc.wantFlagsErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantFlagsErr)
			}

			err = cfg.CheckFiles()
			if tc.wantFilesErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantFilesErr)
			}
		})
	}
}
