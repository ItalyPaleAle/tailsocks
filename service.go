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
		return nil, "", errors.New("--authkey would be saved in the configuration of the service, which every user of the machine can read: leave it out, and log in with the URL the service writes to its --log-file")
	}
	if password != "" && !strings.HasPrefix(password, "@") {
		return nil, "", errors.New("--auth-password with the password itself would be saved in the configuration of the service, which every user of the machine can read: put it in a file inside --state-dir and use '@path/to/file' instead")
	}

	// The service does not run as this user, so it gets neither the environment of this terminal nor this home folder
	// Without these refusals the service would ignore the auth key and wait for a login, or keep failing to find the OAuth2 credentials
	if opts.OAuth2 {
		return nil, "", errors.New("--oauth2 reads its credentials from the home folder of the user or from environment variables, which the service does not get: leave it out, and log in with the URL the service writes to its --log-file")
	}
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return nil, "", fmt.Errorf("%s is set, but the service does not get the environment of this terminal, so it would not use it: clear it, and log in with the URL the service writes to its --log-file", name)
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
// The log file is the only place where a service shows its login URL, so without one the message says how to get it
func serviceLogMessage(logFile string, tailcatMode bool) string {
	switch {
	case logFile != "":
		return "Logs are written to " + logFile
	case tailcatMode:
		return "Logs are not written to a file, because --log-file is not set"
	default:
		return "Logs are not written to a file, because --log-file is not set: if this node is not logged in yet, remove the service and install it again with --log-file to get the login URL"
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
