package service

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serviceArgsFor builds the arguments of the service from userArgs, with cfg holding the values those have once they are parsed
// An auth key in the environment of the test would be refused, so it is cleared
func serviceArgsFor(t *testing.T, cfg Config, userArgs ...string) ([]string, string, error) {
	t.Helper()

	clearAuthKeyEnv(t)

	return serviceArgs(userArgs, &cfg)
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
			args, logFile, err := serviceArgsFor(t, Config{StateDir: "./tsnet-state"}, userArgs...)
			require.NoError(t, err)

			assert.Equal(t, slices.Concat(userArgs, []string{"--state-dir=" + filepath.Join(dir, "tsnet-state")}), args)
			assert.Empty(t, logFile)
		})
	}
}

// TestServiceArgsAbsolutePaths verifies that absolute paths are kept as they are, and that the flags the user passed stay in front of the overrides
func TestServiceArgsAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	logFile := filepath.Join(stateDir, "logs", "service.log")

	cfg := Config{StateDir: stateDir, LogFile: logFile}
	args, gotLogFile, err := serviceArgsFor(t, cfg, "-x", "home-server", "--state-dir", stateDir, "--log-file", logFile)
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

	cfg := Config{StateDir: "state", LogFile: logFile, AuthPassword: passwordFile}
	args, gotLogFile, err := serviceArgsFor(t, cfg, "-x", "home-server", "-s", "state", "--log-file", logFile, "--auth-password", passwordFile)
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

// TestServiceArgsTailcatPaths verifies that the token file and the client key of tailcat mode are made absolute
func TestServiceArgsTailcatPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	tokenFile := "@" + filepath.Join("tsnet-state", "token.txt")
	keyFile := filepath.Join("tsnet-state", "key.json")

	cfg := Config{StateDir: "./tsnet-state", Tailcat: tokenFile, TailcatKey: keyFile}
	args, _, err := serviceArgsFor(t, cfg, "--experimental-tailcat", tokenFile, "--tailcat-key", keyFile)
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

	cfg := Config{StateDir: "./tsnet-state", Tailcat: "tcsometoken", TailcatKey: "new"}
	args, _, err := serviceArgsFor(t, cfg, "--experimental-tailcat", "tcsometoken", "--tailcat-key", "new")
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

// TestFormatStateDirRepairWarning verifies that the warning names every account that had access, and says both when that is expected and what to do when it is not
func TestFormatStateDirRepairWarning(t *testing.T) {
	msg := formatStateDirRepairWarning(`C:\ProgramData\tailsocks`, []string{`MYPC\alice`, "S-1-5-21-123-456-789-1001"})

	assert.Contains(t, msg, `'C:\ProgramData\tailsocks'`)
	assert.Contains(t, msg, `MYPC\alice, S-1-5-21-123-456-789-1001`)
	assert.Contains(t, msg, "Its permissions were reset")
	assert.Contains(t, msg, "Windows Explorer")
	assert.Contains(t, msg, "remove the node from your tailnet")
	assert.Contains(t, msg, UninstallCommand)
}

// TestFormatStateDirErrors verifies that the errors about a state directory that cannot be used say who else has access to it, and how to go on
func TestFormatStateDirErrors(t *testing.T) {
	dir := `C:\ProgramData\tailsocks`

	t.Run("permissions cannot be reset", func(t *testing.T) {
		err := formatStateDirRepairError(dir, []string{`MYPC\alice`, `MYPC\bob`}, os.ErrPermission)
		require.ErrorIs(t, err, os.ErrPermission)
		require.ErrorContains(t, err, `'C:\ProgramData\tailsocks' (MYPC\alice, MYPC\bob)`)
		require.ErrorContains(t, err, "start fresh")
	})

	t.Run("belongs to another account", func(t *testing.T) {
		err := formatStateDirOwnerError(dir, `MYPC\alice`)
		require.ErrorContains(t, err, `belongs to MYPC\alice`)
		require.ErrorContains(t, err, `icacls "C:\ProgramData\tailsocks" /setowner "*S-1-5-32-544"`)
		require.ErrorContains(t, err, "start fresh")
	})
}

// TestServiceArgsRejects verifies what install-service refuses: values a service cannot get when it starts, secrets that would be saved in its configuration, and files outside the state directory
func TestServiceArgsRejects(t *testing.T) {
	tests := map[string]struct {
		cfg     Config
		wantErr []string
	}{
		"password from stdin": {
			cfg:     Config{StateDir: "state", AuthPassword: "-"},
			wantErr: []string{"--auth-password", "@path/to/file"},
		},
		"tailcat token from the environment": {
			cfg:     Config{StateDir: "state", Tailcat: "-", TailcatTokenEnvVar: "TEST_TOKEN"},
			wantErr: []string{"--experimental-tailcat reads the TEST_TOKEN environment variable", "@path/to/file"},
		},
		"auth key": {
			cfg:     Config{StateDir: "state", AuthKey: "tskey-auth-secret"},
			wantErr: []string{"--authkey", "every user of the machine can read"},
		},
		"password on the command line": {
			cfg:     Config{StateDir: "state", AuthPassword: "secret"},
			wantErr: []string{"--auth-password with the password itself", "@path/to/file"},
		},
		"log file outside the state directory": {
			cfg:     Config{StateDir: "state", LogFile: "./tailsocks.log"},
			wantErr: []string{"--log-file must be inside --state-dir"},
		},
		"password file outside the state directory": {
			cfg:     Config{StateDir: "state", AuthPassword: "@password.txt"},
			wantErr: []string{"--auth-password must be inside --state-dir"},
		},
		"tailcat token file outside the state directory": {
			cfg:     Config{StateDir: "state", Tailcat: "@token.txt"},
			wantErr: []string{"--experimental-tailcat must be inside --state-dir"},
		},
		"tailcat key outside the state directory": {
			cfg:     Config{StateDir: "state", Tailcat: "tcsometoken", TailcatKey: "key.json"},
			wantErr: []string{"--tailcat-key must be inside --state-dir"},
		},
		"oauth2": {
			cfg:     Config{StateDir: "state", OAuth2: true},
			wantErr: []string{"--oauth2", "which the service does not get"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			args, logFile, err := serviceArgsFor(t, tc.cfg)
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
			clearAuthKeyEnv(t)
			t.Setenv(name, "tskey-auth-secret")

			args, logFile, err := serviceArgs([]string{"-x", "home-server"}, &Config{StateDir: "state"})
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

// failLoadConfig is a loadConfig for commands that must not parse any flags
func failLoadConfig(t *testing.T) func() *Config {
	t.Helper()

	return func() *Config {
		t.Error("the flags were parsed")
		return &Config{}
	}
}

// TestRunCommandIgnoresNormalRuns verifies that anything that is not a service subcommand is left to the normal flow, untouched
func TestRunCommandIgnoresNormalRuns(t *testing.T) {
	tests := map[string][]string{
		"no arguments":                 {"tailsocks"},
		"flags":                        {"tailsocks", "--exit-node", "home-server"},
		"subcommand that is not first": {"tailsocks", "--exit-node", "home-server", InstallCommand},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			setTestArgs(t, args...)

			handled, err := RunCommand(failLoadConfig(t))
			require.NoError(t, err)
			assert.False(t, handled)
			assert.Equal(t, args, os.Args)
		})
	}
}

// TestRunCommandDropsSubcommand verifies that the subcommand is taken out of the arguments before the command runs
// uninstall-service is used because it checks its arguments before it touches anything, so this never reaches the service manager
func TestRunCommandDropsSubcommand(t *testing.T) {
	setTestArgs(t, "tailsocks", UninstallCommand, "unexpected")

	handled, err := RunCommand(failLoadConfig(t))
	require.Error(t, err)
	assert.True(t, handled)
	assert.Equal(t, []string{"tailsocks", "unexpected"}, os.Args)
}
