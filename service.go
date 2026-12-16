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

	// Name of the log file inside the state directory, used by the service when --log-file is not set
	serviceLogFileName = "tailsocks.log"
)

// runServiceCommand runs the install-service or uninstall-service subcommand, if that is what the process was started with
// It returns false when it was not, and the caller carries on with a normal run
// This has to happen before the flags are parsed, which would not know what to do with the subcommand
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

// serviceArgs returns the arguments the service is started with, and the path of the log file it writes to
// They are the ones install-service was given, followed by overrides that make every path absolute and pin the log file
// The service starts in another directory and as another user, so a relative path would not lead where it does for the person installing it
// When a flag is repeated the last value wins, which is why the overrides come last
func serviceArgs(userArgs []string, opts *Options) (args []string, logFile string, err error) {
	// These read from something a service does not have
	password := strings.TrimSpace(opts.AuthPassword)
	if password == "-" {
		return nil, "", errors.New("--auth-password - reads the password from stdin, which a service does not have: use '@path/to/file' instead")
	}
	if opts.Tailcat == "-" {
		return nil, "", fmt.Errorf("--experimental-tailcat - reads the %s environment variable, which a service does not get from this terminal: use '@path/to/file' instead", tailcatTokenEnvVar)
	}

	// The arguments are saved in the configuration of the service, which every user of the machine can read
	if strings.TrimSpace(opts.AuthKey) != "" {
		return nil, "", errors.New("--authkey would be saved in the configuration of the service, which every user of the machine can read: leave it out, and log in with the URL the service writes to its log file")
	}
	if password != "" && !strings.HasPrefix(password, "@") {
		return nil, "", errors.New("--auth-password with the password itself would be saved in the configuration of the service, which every user of the machine can read: put it in a file inside --state-dir and use '@path/to/file' instead")
	}

	stateDir, err := filepath.Abs(opts.StateDir)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve --state-dir: %w", err)
	}

	logFile = opts.LogFile
	if logFile == "" {
		logFile = filepath.Join(stateDir, serviceLogFileName)
	}

	logFile, err = filepath.Abs(logFile)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve --log-file: %w", err)
	}

	// The log holds the login URL of the node, so it has to stay in the folder that install-service restricts
	if !isInside(stateDir, logFile) {
		return nil, "", errors.New("--log-file must be inside --state-dir, the only folder install-service restricts to administrators, because the log holds the login URL of the node")
	}

	args = slices.Concat(userArgs, []string{"--state-dir=" + stateDir, "--log-file=" + logFile})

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

		path, err = filepath.Abs(path)
		if err != nil {
			return nil, "", fmt.Errorf("failed to resolve --%s: %w", ref.flag, err)
		}

		args = append(args, "--"+ref.flag+"=@"+path)
	}

	// The tailcat key is a path as well, unless it is the keyword that asks for a throwaway key
	keyPath := strings.TrimSpace(opts.TailcatKey)
	if keyPath != "" && keyPath != "new" {
		keyPath, err = filepath.Abs(keyPath)
		if err != nil {
			return nil, "", fmt.Errorf("failed to resolve --tailcat-key: %w", err)
		}

		args = append(args, "--tailcat-key="+keyPath)
	}

	return args, logFile, nil
}

// isInside reports whether path is somewhere below dir
func isInside(dir string, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}
