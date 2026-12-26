package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// Subcommands that install and remove the Windows service
	installServiceCommand   = "install-service"
	uninstallServiceCommand = "uninstall-service"

	// Windows Event Log source name registered under Application
	serviceEventLogSource = "tailsocks"
)

// runServiceCommand runs the install-service or uninstall-service subcommand, if that is what the process was started with
// It returns false when it was not, and the caller carries on with a normal run
func runServiceCommand() (bool, error) {
	if len(os.Args) < 2 {
		return false, nil
	}

	var run func() error
	switch os.Args[1] {
	case installServiceCommand:
		run = installService
	case uninstallServiceCommand:
		run = uninstallService
	default:
		return false, nil
	}

	// Drop the subcommand, so that what follows it reads like the arguments of a normal run
	os.Args = slices.Delete(os.Args, 1, 2)

	return true, run()
}

// serviceArgs returns the arguments the service is started with, and the path of the log file it writes to, which is empty when --log-file is not set
// They are the ones install-service was given, followed by overrides that make every path absolute
// The service starts in another directory and as another user, so a relative path would not lead where it does for the person installing it
func serviceArgs(userArgs []string, opts *Options) (args []string, logFile string, err error) {
	// These read from something a service does not have
	password := strings.TrimSpace(opts.AuthPassword)
	if password == "-" {
		return nil, "", errors.New("--auth-password reads the password from stdin, which a service does not have: use '@path/to/file' instead")
	}
	if opts.Tailcat == "-" {
		return nil, "", fmt.Errorf("--experimental-tailcat reads the %s environment variable, which a service does not get from this terminal: use '@path/to/file' instead", tailcatTokenEnvVar)
	}

	// The arguments are saved in the configuration of the service, which every user of the machine can read
	if strings.TrimSpace(opts.AuthKey) != "" {
		return nil, "", errors.New("--authkey would be saved in the configuration of the service, which every user of the machine can read: leave it out, and log in interactively using the URL install-service prints (or the Windows Event Log)")
	}
	if password != "" && !strings.HasPrefix(password, "@") {
		return nil, "", errors.New("--auth-password with the password itself would be saved in the configuration of the service, which every user of the machine can read: put it in a file inside --state-dir and use '@path/to/file' instead")
	}

	// The service does not run as this user, so it gets neither the environment of this terminal nor this home folder
	// Without these refusals the service would ignore the auth key and wait for a login, or keep failing to find the OAuth2 credentials
	if opts.OAuth2 {
		return nil, "", errors.New("--oauth2 reads its credentials from the home folder of the user or from environment variables, which the service does not get: leave it out, and log in interactively using the URL install-service prints (or the Windows Event Log)")
	}
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return nil, "", fmt.Errorf("%s is set, but the service does not get the environment of this terminal, so it would not use it: clear it, and log in interactively using the URL install-service prints (or the Windows Event Log)", name)
		}
	}

	stateDir, err := filepath.Abs(opts.StateDir)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve --state-dir: %w", err)
	}

	args = slices.Concat(userArgs, []string{"--state-dir=" + stateDir})

	// Without --log-file the service writes no log file, so there is no path to override
	if opts.LogFile != "" {
		logFile, err = filepath.Abs(opts.LogFile)
		if err != nil {
			return nil, "", fmt.Errorf("failed to resolve --log-file: %w", err)
		}

		// The log holds the login URL of the node, so it has to stay in the folder that install-service restricts
		if !isInside(stateDir, logFile) {
			return nil, "", errors.New("--log-file must be inside --state-dir, the only folder install-service restricts to administrators, because the log holds the login URL of the node: pass just a file name, such as 'tailsocks.log', to create it there")
		}

		args = append(args, "--log-file="+logFile)
	}

	// A value like '@path/to/file' names a file the service reads when it starts
	for _, ref := range []struct{ flag, value string }{
		{"auth-password", opts.AuthPassword},
		{"experimental-tailcat", opts.Tailcat},
	} {
		path, ok := strings.CutPrefix(strings.TrimSpace(ref.value), "@")
		path = strings.TrimSpace(path)
		if !ok || path == "" {
			continue
		}

		path, err = servicePath(stateDir, ref.flag, path)
		if err != nil {
			return nil, "", err
		}

		args = append(args, "--"+ref.flag+"=@"+path)
	}

	// The tailcat key is a path as well, unless it is the keyword that asks for a throwaway key
	keyPath := strings.TrimSpace(opts.TailcatKey)
	if keyPath != "" && keyPath != "new" {
		keyPath, err = servicePath(stateDir, "tailcat-key", keyPath)
		if err != nil {
			return nil, "", err
		}

		args = append(args, "--tailcat-key="+keyPath)
	}

	return args, logFile, nil
}

// serviceLogMessage returns what install-service prints about the logs of the service
func serviceLogMessage(logFile string, tailcatMode bool) string {
	switch {
	case logFile != "":
		return "Logs are written to " + logFile
	case tailcatMode:
		return fmt.Sprintf("Logs are not written to a file, because --log-file is not set (startup errors are written to the Windows Application Event Log under source '%s')", serviceEventLogSource)
	default:
		return fmt.Sprintf("Logs are not written to a file, because --log-file is not set (login URLs, auth expiration notices, and startup errors are written to the Windows Application Event Log under source '%s')", serviceEventLogSource)
	}
}

// stateDirACLIssue describes why an existing Windows --state-dir failed the strict Administrators/SYSTEM ACL check
type stateDirACLIssue struct {
	// Reason phrase fitting into "the state directory '<dir>' exists, but <Reason>, so the service cannot trust it"
	reason string

	// Set when a non-admin account has an allow ACE on the state directory (commonly caused by Windows Explorer's UAC prompt)
	unexpectedAccount string

	// Set when the folder owner is neither Administrators nor SYSTEM
	unexpectedOwner string

	// Underlying error when reading permissions failed
	cause error
}

// formatICACLSAccount formats an account name or raw SID for icacls commands
// icacls requires a leading '*' before raw SIDs (e.g. "*S-1-5-21-..."), whereas domain\user names are passed directly
func formatICACLSAccount(account string) string {
	if strings.HasPrefix(account, "S-1-") {
		return "*" + account
	}

	return account
}

// formatStateDirACLError builds a clear, actionable error when an existing Windows --state-dir has unsafe permissions
func formatStateDirACLError(dir string, issue stateDirACLIssue) error {
	switch {
	case issue.unexpectedAccount != "":
		icaclsTarget := formatICACLSAccount(issue.unexpectedAccount)
		return fmt.Errorf(
			"the state directory '%s' exists, but %s, so the service cannot trust it.\n"+
				"This commonly happens after opening the folder in Windows Explorer and clicking Continue on the UAC prompt, which permanently adds your user account to the folder's ACL.\n"+
				"To keep your existing Tailscale state, remove that entry from an administrator terminal and try again:\n"+
				"  icacls \"%s\" /remove \"%s\"\n"+
				"Or remove the directory (or pass a folder that does not exist yet) to start fresh",
			dir, issue.reason, dir, icaclsTarget,
		)

	case issue.unexpectedOwner != "":
		return fmt.Errorf(
			"the state directory '%s' exists, but %s, so the service cannot trust it.\n"+
				"This can happen if the folder was created outside install-service or its ownership was changed in Windows Explorer.\n"+
				"To keep your existing Tailscale state, restore Administrators ownership from an administrator terminal and try again:\n"+
				"  icacls \"%s\" /setowner \"*S-1-5-32-544\"\n"+
				"Or remove the directory (or pass a folder that does not exist yet) to start fresh",
			dir, issue.reason, dir,
		)

	case issue.cause != nil:
		return fmt.Errorf(
			"the state directory '%s' exists, but %s (%w), so the service cannot trust it: remove it, or pass a folder that does not exist yet",
			dir, issue.reason, issue.cause,
		)

	default:
		return fmt.Errorf(
			"the state directory '%s' exists, but %s, so the service cannot trust it.\n"+
				"To keep your existing Tailscale state, reset its permissions to SYSTEM and Administrators only from an administrator terminal and try again:\n"+
				"  icacls \"%s\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"\n"+
				"Or remove the directory (or pass a folder that does not exist yet) to start fresh",
			dir, issue.reason, dir,
		)
	}
}

// servicePath returns the absolute path of a file the service reads or writes, which has to be inside the state directory
// The service runs as LocalSystem, so a file that other users can change would let them choose its password, its token or its key
func servicePath(stateDir string, flag string, path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("failed to resolve --%s: %w", flag, err)
	}

	if !isInside(stateDir, path) {
		return "", fmt.Errorf("--%s must be inside --state-dir, the only folder install-service restricts to administrators, so that nobody else can read or change the file", flag)
	}

	return path, nil
}

// isInside reports whether path is somewhere below dir
func isInside(dir string, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}
