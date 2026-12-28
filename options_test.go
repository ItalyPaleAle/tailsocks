package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/tailsocks/internal/service"
)

// parseArgs runs ParseFlags against a throwaway flag set, so each case starts from a clean slate
// ParseFlags reads the process arguments and the global flag set, both of which are restored afterwards
func parseArgs(t *testing.T, args ...string) (*Options, error) {
	t.Helper()

	prevFlags := pflag.CommandLine
	prevArgs := os.Args
	t.Cleanup(func() {
		pflag.CommandLine = prevFlags
		os.Args = prevArgs
	})

	pflag.CommandLine = pflag.NewFlagSet("tailsocks", pflag.ContinueOnError)
	pflag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"tailsocks"}, args...)

	return ParseFlags()
}

// TestParseFlagsTailnetMode verifies the default mode still requires an exit node and reports no tailcat settings
func TestParseFlagsTailnetMode(t *testing.T) {
	opts, err := parseArgs(t, "--exit-node", "home-server")
	require.NoError(t, err)

	assert.False(t, opts.TailcatMode())
	assert.Equal(t, "home-server", opts.ExitNode)
}

// TestParseFlagsRequiresExitNode verifies that the error names the alternative, since --exit-node is no longer the only way to start
func TestParseFlagsRequiresExitNode(t *testing.T) {
	_, err := parseArgs(t)
	require.Error(t, err)
	require.ErrorContains(t, err, "--exit-node")
	require.ErrorContains(t, err, "--experimental-tailcat")
}

// TestParseFlagsTailcatMode verifies that a token is enough to start, with no exit node and no auth
func TestParseFlagsTailcatMode(t *testing.T) {
	opts, err := parseArgs(t, "--experimental-tailcat", "tcsometoken")
	require.NoError(t, err)

	assert.True(t, opts.TailcatMode())
	assert.Equal(t, "tcsometoken", opts.Tailcat)
	assert.Equal(t, defaultTailcatDNS, opts.TailcatDNS)
}

// TestParseFlagsRejectsTailnetFlagsInTailcatMode verifies that every tailnet-only flag is refused rather than silently ignored
func TestParseFlagsRejectsTailnetFlagsInTailcatMode(t *testing.T) {
	tests := map[string][]string{
		"exit-node":                  {"--exit-node", "home-server"},
		"authkey":                    {"--authkey", "tskey-auth-xxx"},
		"oauth2":                     {"--oauth2"},
		"login-server":               {"--login-server", "https://headscale.example.com"},
		"ephemeral":                  {"--ephemeral"},
		"hostname":                   {"--hostname", "custom"},
		"exit-node-allow-lan-access": {"--exit-node-allow-lan-access"},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseArgs(t, append([]string{"--experimental-tailcat", "tcsometoken"}, args...)...)
			require.Error(t, err)
			require.ErrorContains(t, err, "--"+name)
			require.ErrorContains(t, err, "--experimental-tailcat")
		})
	}
}

// TestParseFlagsRejectsTailcatFlagsInTailnetMode verifies the mirror case, so a typo does not leave a setting quietly unused
func TestParseFlagsRejectsTailcatFlagsInTailnetMode(t *testing.T) {
	tests := map[string][]string{
		"tailcat-key":         {"--tailcat-key", "new"},
		"tailcat-dns":         {"--tailcat-dns", "9.9.9.9:53"},
		"tailcat-derpmap-url": {"--tailcat-derpmap-url", "https://example.com/derpmap.json"},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseArgs(t, append([]string{"--exit-node", "home-server"}, args...)...)
			require.Error(t, err)
			require.ErrorContains(t, err, "--"+name)
			require.ErrorContains(t, err, "requires --experimental-tailcat")
		})
	}
}

// TestParseFlagsTailcatDNSMustBeIP verifies that a hostname is refused, since reaching the resolver would mean resolving it first
func TestParseFlagsTailcatDNSMustBeIP(t *testing.T) {
	_, err := parseArgs(t, "--experimental-tailcat", "tcsometoken", "--tailcat-dns", "dns.example.com:53")
	require.Error(t, err)
	require.ErrorContains(t, err, "ip:port")
}

// TestParseFlagsTailcatDNSAcceptsIPs verifies the forms the docs point at, including the exit node's own resolver
func TestParseFlagsTailcatDNSAcceptsIPs(t *testing.T) {
	tests := []string{"9.9.9.9:53", "127.0.0.53:53", "192.168.1.1:53", "[2606:4700:4700::1111]:53"}

	for _, server := range tests {
		t.Run(server, func(t *testing.T) {
			opts, err := parseArgs(t, "--experimental-tailcat", "tcsometoken", "--tailcat-dns", server)
			require.NoError(t, err)
			assert.Equal(t, server, opts.TailcatDNS)
		})
	}
}

// TestParseFlagsTailcatDNSIgnoredWithLocalDNS verifies that --local-dns turns off the check for a setting that is no longer used
func TestParseFlagsTailcatDNSIgnoredWithLocalDNS(t *testing.T) {
	opts, err := parseArgs(t, "--experimental-tailcat", "tcsometoken", "--local-dns", "--tailcat-dns", "not-an-address")
	require.NoError(t, err)
	assert.True(t, opts.LocalDNS)
}

// TestParseFlagsStillRejectsAuthkeyWithOAuth2 verifies the pre-existing conflict check was not lost in the reshuffle
func TestParseFlagsStillRejectsAuthkeyWithOAuth2(t *testing.T) {
	_, err := parseArgs(t, "--exit-node", "home-server", "--oauth2", "--authkey", "tskey-auth-xxx")
	require.Error(t, err)
	require.ErrorContains(t, err, "--authkey cannot be used together with --oauth2")
}

// TestParseFlagsHelpAndVersionSkipValidation verifies that --help and --version print instead of complaining about a missing mode
func TestParseFlagsHelpAndVersionSkipValidation(t *testing.T) {
	tests := []string{"--help", "--version"}

	for _, flag := range tests {
		t.Run(flag, func(t *testing.T) {
			_, err := parseArgs(t, flag)
			require.NoError(t, err)
		})
	}
}

// TestParseFlagsRequiresAProxy verifies that disabling both listeners is still refused
func TestParseFlagsRequiresAProxy(t *testing.T) {
	_, err := parseArgs(t, "--experimental-tailcat", "tcsometoken", "--socks-addr", "")
	require.Error(t, err)
	require.ErrorContains(t, err, "at least one of --socks-addr and --http-addr")
}

// TestParseFlagsRejectsUnexpectedArguments verifies that a mistyped service subcommand, or one that comes after the flags, is refused instead of starting a normal run
func TestParseFlagsRejectsUnexpectedArguments(t *testing.T) {
	tests := map[string]struct {
		args []string
		want string
	}{
		"mistyped subcommand":          {args: []string{"install-servce", "-x", "linode"}, want: "install-servce"},
		"subcommand after the flags":   {args: []string{"-x", "linode", service.InstallCommand}, want: service.InstallCommand},
		"argument after the separator": {args: []string{"-x", "linode", "--", "extra"}, want: "extra"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseArgs(t, tc.args...)
			require.Error(t, err)
			require.ErrorContains(t, err, `unexpected argument "`+tc.want+`"`)
			require.ErrorContains(t, err, "must come before the flags")
		})
	}
}

// TestParseFlagsLogFile verifies that a file name on its own goes in the state directory, and that a path with a folder is left alone
func TestParseFlagsLogFile(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	absolute := filepath.Join(t.TempDir(), "tailsocks.log")

	tests := map[string]struct {
		args []string
		want string
	}{
		"not set":                     {args: nil, want: ""},
		"empty":                       {args: []string{"--log-file="}, want: ""},
		"file name":                   {args: []string{"--state-dir", stateDir, "--log-file", "tailsocks.log"}, want: filepath.Join(stateDir, "tailsocks.log")},
		"file name before state dir":  {args: []string{"--log-file", "tailsocks.log", "--state-dir", stateDir}, want: filepath.Join(stateDir, "tailsocks.log")},
		"file name, default state":    {args: []string{"--log-file", "tailsocks.log"}, want: filepath.Join("tsnet-state", "tailsocks.log")},
		"file name without extension": {args: []string{"--state-dir", stateDir, "--log-file", "log"}, want: filepath.Join(stateDir, "log")},
		"file name with dots":         {args: []string{"--state-dir", stateDir, "--log-file", "..log"}, want: filepath.Join(stateDir, "..log")},
		"current directory":           {args: []string{"--state-dir", stateDir, "--log-file", "./tailsocks.log"}, want: "./tailsocks.log"},
		"parent directory":            {args: []string{"--state-dir", stateDir, "--log-file", "../tailsocks.log"}, want: "../tailsocks.log"},
		"relative path":               {args: []string{"--state-dir", stateDir, "--log-file", "logs/tailsocks.log"}, want: "logs/tailsocks.log"},
		"absolute path":               {args: []string{"--state-dir", stateDir, "--log-file", absolute}, want: absolute},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			opts, err := parseArgs(t, append([]string{"--exit-node", "home-server"}, tc.args...)...)
			require.NoError(t, err)
			assert.Equal(t, tc.want, opts.LogFile)
		})
	}
}

// TestParseFlagsLogFileRejectsFolders verifies that a log file that can only be a folder is refused before anything starts
func TestParseFlagsLogFileRejectsFolders(t *testing.T) {
	for _, logFile := range []string{".", "..", "/", "logs/", "logs/.", "logs/.."} {
		t.Run(logFile, func(t *testing.T) {
			_, err := parseArgs(t, "--exit-node", "home-server", "--log-file", logFile)
			require.ErrorContains(t, err, "invalid --log-file")
			require.ErrorContains(t, err, "expected a file, not a folder")
		})
	}
}

// TestResolveLogFileWindows verifies the paths that only mean something on Windows: backslashes, drive letters and device names
func TestResolveLogFileWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("backslashes, drive letters and device names are ordinary file names outside of Windows")
	}

	stateDir := `C:\ProgramData\tailsocks`

	tests := map[string]string{
		"tailsocks.log":         filepath.Join(stateDir, "tailsocks.log"),
		`.\tailsocks.log`:       `.\tailsocks.log`,
		`logs\tailsocks.log`:    `logs\tailsocks.log`,
		`C:\logs\tailsocks.log`: `C:\logs\tailsocks.log`,
		// A path that is relative to the current directory of a drive
		"C:tailsocks.log": "C:tailsocks.log",
		// The device that discards what is written to it
		"NUL": "NUL",
	}

	for logFile, want := range tests {
		t.Run(logFile, func(t *testing.T) {
			got, err := resolveLogFile(stateDir, logFile)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	for _, logFile := range []string{`logs\`, `C:\`, "C:"} {
		t.Run(logFile, func(t *testing.T) {
			_, err := resolveLogFile(stateDir, logFile)
			require.ErrorContains(t, err, "expected a file, not a folder")
		})
	}
}
