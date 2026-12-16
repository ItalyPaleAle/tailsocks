//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// Name of the Windows service
	serviceName = "tailsocks"

	// Shown next to the service in the Services console
	serviceDescription = "SOCKS5 and HTTP proxy that routes traffic through a Tailscale exit node"

	// How long uninstalling waits for the service to stop before giving up
	serviceStopTimeout = 30 * time.Second

	// How often uninstalling checks whether the service has stopped
	servicePollInterval = 300 * time.Millisecond

	// How long the service manager is told that stopping can take, in milliseconds
	serviceStopWaitHint = 30000

	// How long the service has to run without failing before the failure count starts over, in seconds
	// It is a day so that a service that keeps failing stays at the longest restart delay, instead of retrying quickly forever
	serviceFailureResetPeriod = 24 * 60 * 60

	// Go reports symbolic links as ModeSymlink, and junctions and other reparse points as ModeIrregular
	linkModes = fs.ModeSymlink | fs.ModeIrregular

	// File that tsnet keeps the state of the node in, which marks the state directory of an earlier run
	tsnetStateFile = "tailscaled.state"
)

// installService installs tailsocks as a Windows service, which starts at boot, and starts it
// The flags that follow the subcommand are the ones the service runs with
func installService() error {
	opts := parseOptions()

	args, logFile, err := serviceArgs(os.Args[1:], opts)
	if err != nil {
		return err
	}

	// Fail now on what the service would only reject when it starts, and then keep being restarted
	// This comes before the service manager is contacted, so that a bad flag is also reported from a terminal that is not elevated
	_, err = ParsePortForwards(opts.TCPForwards)
	if err != nil {
		return err
	}

	_, _, err = resolveProxyAuth(opts)
	if err != nil {
		return err
	}

	stateDir, err := filepath.Abs(opts.StateDir)
	if err != nil {
		return fmt.Errorf("failed to resolve --state-dir: %w", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to find the path of this executable: %w", err)
	}

	// The service runs this file as LocalSystem, so whoever can replace it can run code as LocalSystem
	// Only administrators can change what is under Program Files
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return fmt.Errorf("failed to find the Program Files folder: %w", err)
	}
	if !isInside(programFiles, exePath) {
		return fmt.Errorf("move %s into a folder under %s first: the service runs it as LocalSystem, so it must be somewhere only administrators can change", exePath, programFiles)
	}

	m, err := connectServiceManager()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()

	alreadyInstalled := fmt.Errorf("the %s service is already installed: run '%s %s' first, to be able to install it again with different flags", serviceName, filepath.Base(exePath), uninstallServiceCommand)

	// An existing service is looked for before anything is changed, so that a failed install leaves the state directory as it was
	existing, err := m.OpenService(serviceName)
	if err == nil {
		_ = existing.Close()
		return alreadyInstalled
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("failed to check whether the service is installed: %w", err)
	}

	// Only an elevated terminal gets this far, so a terminal that is not elevated never locks its own folder and then fails
	err = lockStateDir(stateDir)
	if err != nil {
		return err
	}

	// Without a service account the service runs as LocalSystem
	// The start is delayed so that it does not compete with the services that bring up the network
	s, err := m.CreateService(serviceName, exePath, mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      serviceName,
		Description:      serviceDescription,
	}, args...)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_EXISTS):
		return alreadyInstalled
	case errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE):
		return fmt.Errorf("the %s service is still being deleted: close the Services console and any other program that has it open, then try again", serviceName)
	case err != nil:
		return fmt.Errorf("failed to create the service: %w", err)
	}
	defer func() { _ = s.Close() }()

	err = configureRecovery(s)
	if err != nil {
		// Do not leave a half-configured service behind
		_ = s.Delete()
		return err
	}

	err = s.Start()
	if err != nil {
		return fmt.Errorf("the service was installed, but it failed to start (the log file is '%s'): %w", logFile, err)
	}

	fmt.Printf("Installed and started the %s service\nLogs are written to %s\nTo remove it, run '%s %s' from an administrator terminal\n", serviceName, logFile, filepath.Base(exePath), uninstallServiceCommand) //nolint:forbidigo

	return nil
}

// lockStateDir hands the state directory, and what is already in it, to the administrators, and limits access to them and to SYSTEM, which the service runs as
// A directory under C:\ProgramData lets every local user read it, and this one holds the keys of the node
// The owner changes too, because the owner of a file can always give itself access to it again
func lockStateDir(dir string) error {
	err := checkStateDir(dir)
	if err != nil {
		return err
	}

	err = os.MkdirAll(dir, 0o700)
	if err != nil {
		return fmt.Errorf("failed to create the state directory '%s': %w", dir, err)
	}

	// The directory belongs to the Administrators group, and its DACL is protected, so it does not inherit anything from the parent folder
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("failed to restrict the permissions of the state directory '%s': %w", dir, err)
	}

	// The files of an earlier run lose any permission of their own, and keep only what they inherit from the directory
	// The DACL is empty rather than missing, since a missing DACL would let everyone in
	childSD, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	childDACL, _, err := childSD.DACL()
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}

		// A link that showed up after checkStateDir is refused, since setting its permissions would change wherever it points
		if d.Type()&linkModes != 0 {
			return fmt.Errorf("'%s' is a link", path)
		}

		err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, owner, nil, childDACL, nil)
		if err != nil {
			return fmt.Errorf("'%s': %w", path, err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to restrict the permissions of the files in the state directory '%s': %w", dir, err)
	}

	return nil
}

// checkStateDir refuses a state directory that install-service should not take over
// Through a link the permissions would reach wherever it points, so a link is refused anywhere in the tree
// tsnet creates folders of its own next to its state, such as certs and profile-data, so the state directory of an earlier run can hold folders
// Any other state directory only holds files, such as a password file, so a folder in it means that the path is most likely wrong, and that the whole tree under it would be locked
func checkStateDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to check the state directory '%s': %w", dir, err)
	}
	if !info.IsDir() || info.Mode()&linkModes != 0 {
		return fmt.Errorf("the state directory '%s' is a link or a file: pass a folder", dir)
	}

	state, err := os.Lstat(filepath.Join(dir, tsnetStateFile))
	usedBefore := err == nil && state.Mode().IsRegular()

	// The first entry that makes the folder unfit is reported as it is, rather than as a failure to walk the folder
	var refusal error
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}

		name := strings.TrimPrefix(path, dir+string(filepath.Separator))
		switch {
		case d.Type()&linkModes != 0:
			refusal = fmt.Errorf("the state directory '%s' holds '%s', which is a link: remove the link, since setting its permissions would change wherever it points", dir, name)
		case d.IsDir() && !usedBefore:
			refusal = fmt.Errorf("the state directory '%s' holds the folder '%s', but no %s: pass a new folder, or the state directory of an earlier run", dir, name, tsnetStateFile)
		default:
			return nil
		}

		return filepath.SkipAll
	})
	if err != nil {
		return fmt.Errorf("failed to check the state directory '%s': %w", dir, err)
	}

	return refusal
}

// configureRecovery makes the service manager restart the service every time it fails, waiting longer after each failure
func configureRecovery(s *mgr.Service) error {
	err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		// The last action is repeated for every failure after that
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, serviceFailureResetPeriod)
	if err != nil {
		return fmt.Errorf("failed to set the recovery actions of the service: %w", err)
	}

	// Without this only a crash would restart the service, and not a stop with an error, which is how the service reports that the proxy failed
	err = s.SetRecoveryActionsOnNonCrashFailures(true)
	if err != nil {
		return fmt.Errorf("failed to set the recovery actions of the service: %w", err)
	}

	return nil
}

// uninstallService stops the service, waiting for it to be done, and deletes it
func uninstallService() error {
	if len(os.Args) > 1 {
		return fmt.Errorf("%s does not take any arguments", uninstallServiceCommand)
	}

	m, err := connectServiceManager()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("the %s service is not installed", serviceName)
	}
	if err != nil {
		return fmt.Errorf("failed to open the service: %w", err)
	}
	defer func() { _ = s.Close() }()

	status, err := s.Query()
	if err != nil {
		return fmt.Errorf("failed to query the state of the service: %w", err)
	}

	if status.State != svc.Stopped {
		status, err = s.Control(svc.Stop)
		// A service that has stopped already, or that is already stopping, does not take the request, and the wait below covers both
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return fmt.Errorf("failed to stop the service: %w", err)
		}

		deadline := time.Now().Add(serviceStopTimeout)
		for status.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("the service did not stop within %v, so it was not deleted", serviceStopTimeout)
			}

			time.Sleep(servicePollInterval)

			status, err = s.Query()
			if err != nil {
				return fmt.Errorf("failed to query the state of the service: %w", err)
			}
		}
	}

	err = s.Delete()
	if err != nil {
		return fmt.Errorf("failed to delete the service: %w", err)
	}

	fmt.Printf("Stopped and removed the %s service\n", serviceName) //nolint:forbidigo

	return nil
}

// connectServiceManager connects to the Windows service manager, which only administrators are allowed to
func connectServiceManager() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("access denied: run this from an elevated (administrator) terminal")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to the service manager: %w", err)
	}

	return m, nil
}

// runAsService runs the proxy as a Windows service, when the process was started by the service manager
// It returns false, without doing anything, when the process was not
// If true, it blocks until the service has stopped
func runAsService(opts *Options) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf("failed to detect whether the process runs as a service: %w", err)
	}
	if !isService {
		return false, nil
	}

	h := &serviceHandler{opts: opts}

	err = svc.Run(serviceName, h)
	if err != nil {
		return true, fmt.Errorf("failed to run the service: %w", err)
	}

	return true, h.err
}

// serviceHandler runs the proxy for the service manager, and relays its stop requests
type serviceHandler struct {
	opts *Options

	// How the proxy ended, which is nil after a stop that was asked for
	err error
}

// Execute implements svc.Handler
func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	// The context is canceled when the service is asked to stop, which is what makes the proxy shut down
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, h.opts)
	}()

	// Say that the service is running right away rather than once the tunnel is up
	// Joining a tailnet can wait on a login for as long as it takes, and the service manager would give up on a service that is slow to start
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case req := <-requests:
			//nolint:exhaustive // Stop and shutdown are the only requests the service accepts, besides the interrogation every service must answer
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				// The loop goes on answering the service manager while the proxy shuts down, and the done case below ends it
				status <- svc.Status{State: svc.StopPending, WaitHint: serviceStopWaitHint}
				cancel()
			}

		case err := <-done:
			return h.finish(err)
		}
	}
}

// finish records how the proxy ended, and returns what to report to the service manager
func (h *serviceHandler) finish(err error) (bool, uint32) {
	h.err = err
	if err != nil {
		// Stopping with an error code is what makes the service manager restart the service
		return true, 1
	}

	return false, 0
}
