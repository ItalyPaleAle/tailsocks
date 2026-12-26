package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serviceArgsFor parses args the way a normal run of tailsocks would, then builds the arguments of the service from them
// An auth key in the environment of the test would be refused, so it is cleared
func serviceArgsFor(t *testing.T, args ...string) ([]string, string, error) {
	t.Helper()

	clearAuthKeyEnv(t)

	opts, err := parseArgs(t, args...)
	require.NoError(t, err)

	return serviceArgs(args, opts)
}

// TestServiceArgsDefaults verifies that the state directory is pinned to an absolute path, and that the service gets no log file unless --log-file is set
func TestServiceArgsDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	tests := map[string][]string{
		"no log file":    {"--exit-node", "home-server"},
		"empty log file": {"--exit-node", "home-server", "--log-file="},
	}

	for name, userArgs := range tests {
		t.Run(name, func(t *testing.T) {
			args, logFile, err := serviceArgsFor(t, userArgs...)
			require.NoError(t, err)

			assert.Equal(t, slices.Concat(userArgs, []string{"--state-dir=" + filepath.Join(dir, "tsnet-state")}), args)
			assert.Empty(t, logFile)

			// The service parses these arguments when it starts, so they must not turn file logging back on
			opts, err := parseArgs(t, args...)
			require.NoError(t, err)
			assert.Empty(t, opts.LogFile)
		})
	}
}

// TestServiceArgsAbsolutePaths verifies that absolute paths are kept as they are, and that the flags the user passed stay in front of the overrides
func TestServiceArgsAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	logFile := filepath.Join(stateDir, "logs", "service.log")

	args, gotLogFile, err := serviceArgsFor(t, "-x", "home-server", "--state-dir", stateDir, "--log-file", logFile)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"-x", "home-server", "--state-dir", stateDir, "--log-file", logFile,
		"--state-dir=" + stateDir, "--log-file=" + logFile,
	}, args)
	assert.Equal(t, logFile, gotLogFile)
}

// TestServiceArgsRelativePaths verifies that relative paths are resolved against the directory install-service ran in, including the password file
func TestServiceArgsRelativePaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	logFile := filepath.Join("state", "logs", "service.log")

	passwordFile := "@" + filepath.Join("state", "password.txt")

	args, gotLogFile, err := serviceArgsFor(t, "-x", "home-server", "-s", "state", "--log-file", logFile, "--auth-password", passwordFile)
	require.NoError(t, err)

	wantLogFile := filepath.Join(dir, "state", "logs", "service.log")

	assert.Equal(t, []string{
		"-x", "home-server", "-s", "state", "--log-file", logFile, "--auth-password", passwordFile,
		"--state-dir=" + filepath.Join(dir, "state"),
		"--log-file=" + wantLogFile,
		"--auth-password=@" + filepath.Join(dir, "state", "password.txt"),
	}, args)
	assert.Equal(t, wantLogFile, gotLogFile)
}

// TestServiceArgsLogFileName verifies that a log file that is just a file name goes in the state directory, wherever install-service runs
func TestServiceArgsLogFileName(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	args, logFile, err := serviceArgsFor(t, "-x", "home-server", "--state-dir", "state", "--log-file", "tailsocks.log")
	require.NoError(t, err)

	wantLogFile := filepath.Join(dir, "state", "tailsocks.log")

	assert.Equal(t, []string{
		"-x", "home-server", "--state-dir", "state", "--log-file", "tailsocks.log",
		"--state-dir=" + filepath.Join(dir, "state"),
		"--log-file=" + wantLogFile,
	}, args)
	assert.Equal(t, wantLogFile, logFile)

	// The service parses these arguments when it starts, and has to end up with the same file
	opts, err := parseArgs(t, args...)
	require.NoError(t, err)
	assert.Equal(t, wantLogFile, opts.LogFile)
}

// TestServiceArgsTailcatPaths verifies that the token file and the client key of tailcat mode are made absolute
func TestServiceArgsTailcatPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	tokenFile := "@" + filepath.Join("tsnet-state", "token.txt")
	keyFile := filepath.Join("tsnet-state", "key.json")

	args, _, err := serviceArgsFor(t, "--experimental-tailcat", tokenFile, "--tailcat-key", keyFile)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"--experimental-tailcat", tokenFile, "--tailcat-key", keyFile,
		"--state-dir=" + filepath.Join(dir, "tsnet-state"),
		"--experimental-tailcat=@" + filepath.Join(dir, "tsnet-state", "token.txt"),
		"--tailcat-key=" + filepath.Join(dir, "tsnet-state", "key.json"),
	}, args)
}

// TestServiceArgsTailcatThrowawayKey verifies that 'new' is not mistaken for a path, and that a token passed directly is left alone
func TestServiceArgsTailcatThrowawayKey(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	args, _, err := serviceArgsFor(t, "--experimental-tailcat", "tcsometoken", "--tailcat-key", "new")
	require.NoError(t, err)

	assert.Equal(t, []string{
		"--experimental-tailcat", "tcsometoken", "--tailcat-key", "new",
		"--state-dir=" + filepath.Join(dir, "tsnet-state"),
	}, args)
}

// TestServiceLogMessage verifies that install-service says where the logs are, and explains Event Log fallback when there is no log file
func TestServiceLogMessage(t *testing.T) {
	logFile := filepath.Join("state", "tailsocks.log")

	assert.Equal(t, "Logs are written to "+logFile, serviceLogMessage(logFile, false))
	assert.Equal(t, "Logs are written to "+logFile, serviceLogMessage(logFile, true))

	msg := serviceLogMessage("", false)
	assert.Contains(t, msg, "Logs are not written to a file")
	assert.Contains(t, msg, "login URL")
	assert.Contains(t, msg, "Windows Application Event Log")

	// There is no login in tailcat mode
	msg = serviceLogMessage("", true)
	assert.Contains(t, msg, "Logs are not written to a file")
	assert.Contains(t, msg, "Windows Application Event Log")
	assert.NotContains(t, msg, "login URL")
}

// TestFormatStateDirACLError verifies that ACL errors explain the Windows Explorer UAC trap and provide concrete icacls recovery commands
func TestFormatStateDirACLError(t *testing.T) {
	dir := `C:\ProgramData\tailsocks`

	t.Run("unexpected user account from Explorer UAC prompt", func(t *testing.T) {
		err := formatStateDirACLError(dir, stateDirACLIssue{
			reason:            `it lets MYPC\alice in`,
			unexpectedAccount: `MYPC\alice`,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `exists, but it lets MYPC\alice in`)
		assert.Contains(t, err.Error(), "Windows Explorer")
		assert.Contains(t, err.Error(), "UAC prompt")
		assert.Contains(t, err.Error(), `icacls "C:\ProgramData\tailsocks" /remove "MYPC\alice"`)
	})

	t.Run("raw SID formats with leading asterisk for icacls", func(t *testing.T) {
		err := formatStateDirACLError(dir, stateDirACLIssue{
			reason:            "it lets S-1-5-21-123-456-789-1001 in",
			unexpectedAccount: "S-1-5-21-123-456-789-1001",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `/remove "*S-1-5-21-123-456-789-1001"`)
	})

	t.Run("unexpected owner", func(t *testing.T) {
		err := formatStateDirACLError(dir, stateDirACLIssue{
			reason:          `it belongs to MYPC\alice`,
			unexpectedOwner: `MYPC\alice`,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `exists, but it belongs to MYPC\alice`)
		assert.Contains(t, err.Error(), `/setowner "*S-1-5-32-544"`)
	})

	t.Run("null DACL resets permissions", func(t *testing.T) {
		err := formatStateDirACLError(dir, stateDirACLIssue{
			reason: "it lets everyone in",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exists, but it lets everyone in")
		assert.Contains(t, err.Error(), "/inheritance:r /grant:r")
	})

	t.Run("underlying read error preserved", func(t *testing.T) {
		cause := os.ErrPermission
		err := formatStateDirACLError(dir, stateDirACLIssue{
			reason: "its permissions cannot be read",
			cause:  cause,
		})
		require.ErrorIs(t, err, cause)
	})
}

// TestServiceArgsRejects verifies what install-service refuses: values a service cannot get when it starts, secrets that would be saved in its configuration, and files outside the state directory
func TestServiceArgsRejects(t *testing.T) {
	tests := map[string]struct {
		args    []string
		wantErr []string
	}{
		"password from stdin": {
			args:    []string{"-x", "home-server", "--auth-password", "-"},
			wantErr: []string{"--auth-password", "@path/to/file"},
		},
		"tailcat token from the environment": {
			args:    []string{"--experimental-tailcat", "-"},
			wantErr: []string{"--experimental-tailcat", "@path/to/file"},
		},
		"auth key": {
			args:    []string{"-x", "home-server", "--authkey", "tskey-auth-secret"},
			wantErr: []string{"--authkey", "every user of the machine can read"},
		},
		"password on the command line": {
			args:    []string{"-x", "home-server", "--auth-password", "secret"},
			wantErr: []string{"--auth-password with the password itself", "@path/to/file"},
		},
		"log file outside the state directory": {
			args:    []string{"-x", "home-server", "--state-dir", "state", "--log-file", "./tailsocks.log"},
			wantErr: []string{"--log-file must be inside --state-dir"},
		},
		"password file outside the state directory": {
			args:    []string{"-x", "home-server", "--state-dir", "state", "--auth-password", "@password.txt"},
			wantErr: []string{"--auth-password must be inside --state-dir"},
		},
		"tailcat token file outside the state directory": {
			args:    []string{"--state-dir", "state", "--experimental-tailcat", "@token.txt"},
			wantErr: []string{"--experimental-tailcat must be inside --state-dir"},
		},
		"tailcat key outside the state directory": {
			args:    []string{"--state-dir", "state", "--experimental-tailcat", "tcsometoken", "--tailcat-key", "key.json"},
			wantErr: []string{"--tailcat-key must be inside --state-dir"},
		},
		"oauth2": {
			args:    []string{"-x", "home-server", "--oauth2"},
			wantErr: []string{"--oauth2", "which the service does not get"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			args, logFile, err := serviceArgsFor(t, tc.args...)
			for _, want := range tc.wantErr {
				require.ErrorContains(t, err, want)
			}
			assert.Nil(t, args)
			assert.Empty(t, logFile)
		})
	}
}

// TestServiceArgsRejectsAuthKeyEnv verifies that an auth key in the environment is refused, since the service would not get it, and would wait for a login instead
func TestServiceArgsRejectsAuthKeyEnv(t *testing.T) {
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		t.Run(name, func(t *testing.T) {
			opts, err := parseArgs(t, "-x", "home-server")
			require.NoError(t, err)

			clearAuthKeyEnv(t)
			t.Setenv(name, "tskey-auth-secret")

			args, logFile, err := serviceArgs([]string{"-x", "home-server"}, opts)
			require.ErrorContains(t, err, name+" is set")
			assert.Nil(t, args)
			assert.Empty(t, logFile)
		})
	}
}

// clearAuthKeyEnv empties the environment variables that hold an auth key, for the duration of the test
func clearAuthKeyEnv(t *testing.T) {
	t.Helper()

	t.Setenv("TS_AUTHKEY", "")
	t.Setenv("TS_AUTH_KEY", "")
}

// setTestArgs sets the process arguments for the duration of the test
func setTestArgs(t *testing.T, args ...string) {
	t.Helper()

	prevArgs := os.Args
	t.Cleanup(func() { os.Args = prevArgs })

	os.Args = args
}

// TestRunServiceCommandIgnoresNormalRuns verifies that anything that is not a service subcommand is left to the normal flow, untouched
func TestRunServiceCommandIgnoresNormalRuns(t *testing.T) {
	tests := map[string][]string{
		"no arguments":                 {"tailsocks"},
		"flags":                        {"tailsocks", "--exit-node", "home-server"},
		"subcommand that is not first": {"tailsocks", "--exit-node", "home-server", installServiceCommand},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			setTestArgs(t, args...)

			handled, err := runServiceCommand()
			require.NoError(t, err)
			assert.False(t, handled)
			assert.Equal(t, args, os.Args)
		})
	}
}

// TestRunServiceCommandDropsSubcommand verifies that the subcommand is taken out of the arguments before the command runs
// uninstall-service is used because it checks its arguments before it touches anything, so this never reaches the service manager
func TestRunServiceCommandDropsSubcommand(t *testing.T) {
	setTestArgs(t, "tailsocks", uninstallServiceCommand, "unexpected")

	handled, err := runServiceCommand()
	require.Error(t, err)
	assert.True(t, handled)
	assert.Equal(t, []string{"tailsocks", "unexpected"}, os.Args)
}
