//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/italypaleale/go-kit/signals"
	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// Name of the Windows service
	serviceName = "tailsocks"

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

	// Permissions of the state directory: it belongs to the Administrators group, and only SYSTEM and the administrators can open it or what is in it
	// The DACL is protected, so it does not inherit anything from C:\ProgramData
	stateDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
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

	err = checkStateDirLocation(stateDir)
	if err != nil {
		return err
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
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("failed to check whether the service is installed: %w", err)
	}

	err = checkStateDir(stateDir)
	if err != nil {
		return err
	}

	// Only an elevated terminal gets this far, so a terminal that is not elevated never locks its own folder and then fails
	accounts, err := lockStateDir(stateDir)
	if err != nil {
		return err
	}
	if len(accounts) > 0 {
		slog.Warn(formatStateDirRepairWarning(stateDir, accounts))
	}

	// The files the service reads when it starts are inside the state directory, which may only exist from this point on, so they are checked last
	// When one is missing, the state directory stays, so that the file can be written there before running install-service again
	_, _, err = resolveProxyAuth(opts)
	if err == nil && strings.HasPrefix(opts.Tailcat, "@") {
		_, err = readTailcatTokenFile(strings.TrimPrefix(opts.Tailcat, "@"))
	}
	if err != nil {
		return fmt.Errorf("%w (the state directory '%s' exists now, and only administrators can write to it: put the file there from this terminal, then run install-service again)", err, stateDir)
	}

	// Without a service account the service runs as LocalSystem
	// The start is delayed so that it does not compete with the services that bring up the network
	s, err := m.CreateService(serviceName, exePath, mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      serviceName,
		Description:      "SOCKS5 and HTTP proxy that routes traffic through a Tailscale exit node",
	}, args...)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_EXISTS):
		return alreadyInstalled
	case errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE):
		return fmt.Errorf("the %s service is still being deleted: close the Services console and any other program that has it open, then try again", serviceName)
	case err != nil:
		return fmt.Errorf("failed to create the service: %w", err)
	}
	defer func() {
		_ = s.Close()
	}()

	err = configureRecovery(s)
	if err != nil {
		// Do not leave a half-configured service behind
		_ = s.Delete()
		return err
	}

	// Register the Windows Application Event Log source so startup errors, login URLs, and auth expiration notices format cleanly
	err = installEventLogSource(serviceName)
	if err != nil {
		slog.Warn("Failed to register Windows Event Log source; continuing without Event Log registration", "error", err)
	}

	// Create a restricted ephemeral named pipe before starting the service so it can send live startup status back to this terminal
	var (
		pipeListener net.Listener
		startArgs    []string
	)
	pipeName, pipeErr := generateStartupPipeName()
	if pipeErr == nil {
		pipeListener, pipeErr = listenStartupPipe(pipeName)
	}
	if pipeErr != nil {
		slog.Warn("Failed to create startup status pipe; live startup status will not be shown", "error", pipeErr)
	} else {
		defer func() {
			_ = pipeListener.Close()
		}()
		startArgs = []string{startupPipeArgPrefix + pipeName}
	}

	err = s.Start(startArgs...)
	if err != nil {
		return fmt.Errorf(
			"the service was installed, but it failed to start (%s; check the Windows Application Event Log with: %s): %w",
			serviceLogHint(logFile), serviceEventLogCommand(serviceName), err,
		)
	}

	var (
		ev      startupStatusEvent
		waitErr error
	)
	if pipeListener != nil {
		fmt.Printf("Waiting for the %s service to start (press Ctrl+C to stop waiting)…\n", serviceName) //nolint:forbidigo

		sigCtx := signals.SignalContext(context.Background())
		waitCtx, cancelWait := context.WithTimeout(sigCtx, startupWaitTimeout)
		defer cancelWait()

		ev, waitErr = waitForStartupEvent(waitCtx, pipeListener)
	} else {
		waitErr = pipeErr
	}

	output, err := formatInstallServiceResult(filepath.Base(exePath), logFile, opts.TailcatMode(), ev, waitErr)
	if err != nil {
		return err
	}

	fmt.Print(output) //nolint:forbidigo

	return nil
}

// checkStateDirLocation refuses a state directory that is not right inside C:\ProgramData
// The service runs as LocalSystem, so whoever can rename a folder on the way to the state directory can put a link in its place, and have the service write through it
// Users can create folders in C:\ProgramData, but they cannot rename C:\ProgramData, nor a folder that the administrators created in it
func checkStateDirLocation(stateDir string) error {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return fmt.Errorf("failed to find the ProgramData folder: %w", err)
	}

	if !isRightInside(programData, stateDir) {
		return fmt.Errorf(
			"pass a --state-dir right inside %s, such as %s: the service runs as LocalSystem, so other users must not be able to rename any folder on the way to its state",
			programData, filepath.Join(programData, serviceName),
		)
	}

	return nil
}

// isRightInside reports whether dir is a direct child of parent
func isRightInside(parent string, dir string) bool {
	return strings.EqualFold(filepath.Dir(dir), filepath.Clean(parent))
}

// isStateDirManaged reports whether the service that is starting has to look after the permissions of its state directory, which is the case for any that install-service installed
// A service that someone set up by hand can run as another account, or keep its state in a folder that others need, and locking that folder would break it
func isStateDirManaged(stateDir string) (bool, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, fmt.Errorf("failed to find the account the service runs as: %w", err)
	}
	if !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return false, nil
	}

	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return false, fmt.Errorf("failed to find the ProgramData folder: %w", err)
	}

	return isRightInside(programData, stateDir), nil
}

// lockStateDir makes sure that only the administrators and SYSTEM, which the service runs as, can open the state directory, which holds the keys of the node, and what is in it
// A missing directory is created with those permissions in place, so that nobody else ever gets to open it
// An existing one that lets other accounts in is fixed, and their names are returned, for the caller to warn about them
// The warning matters because fixing the permissions does not undo what those accounts already did, and a file they still have open keeps the access it was opened with
// Nothing is changed when nobody else is let in, or when the fix is refused
func lockStateDir(dir string) ([]string, error) {
	var (
		accounts []string
		lockErr  error
	)

	// The administrators and SYSTEM have these privileges, but they are off until a process asks for them
	// They give access to files whose own permissions leave out even SYSTEM, which could not be fixed otherwise
	err := winio.RunWithPrivileges([]string{winio.SeBackupPrivilege, winio.SeRestorePrivilege}, func() error {
		accounts, lockErr = lockStateDirPrivileged(dir)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get the privileges to check the permissions of the state directory '%s': %w", dir, err)
	}

	return accounts, lockErr
}

// lockStateDirPrivileged does the work of lockStateDir, on a thread that has the privileges for it
func lockStateDirPrivileged(dir string) ([]string, error) {
	sd, err := windows.SecurityDescriptorFromString(stateDirSDDL)
	if err != nil {
		return nil, fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, fmt.Errorf("invalid state directory '%s': %w", dir, err)
	}

	// A directory that exists already is not created again, and the checks below decide whether it can be used
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))

	err = windows.CreateDirectory(name, &sa)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, fmt.Errorf("failed to create the state directory '%s': %w", dir, err)
	}

	// The handle stays open until the files inside are done too
	// It lists the directory without sharing delete access, which keeps the directory from being renamed in the meantime
	root, err := openNoFollow(dir, windows.FILE_LIST_DIRECTORY)
	if err != nil {
		return nil, fmt.Errorf("the state directory '%s': %w", dir, err)
	}
	defer func() {
		_ = windows.CloseHandle(root)
	}()

	// Any user can create a folder in C:\ProgramData, so one that belongs to somebody else may have been put there, with a Tailscale state of their choice in it
	// The permissions of such a folder could be fixed, but what is in it still could not be trusted
	owner, _, err := otherAccounts(root)
	if err != nil {
		return nil, fmt.Errorf("failed to check the permissions of the state directory '%s': %w", dir, err)
	}
	if owner != "" {
		return nil, formatStateDirOwnerError(dir, owner)
	}

	accounts, err := findOtherAccounts(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to check the permissions of the state directory '%s': %w", dir, err)
	}
	if len(accounts) == 0 {
		return nil, nil
	}

	err = resetStateDir(dir, root, sd)
	if err != nil {
		return nil, formatStateDirRepairError(dir, accounts, err)
	}

	// Trust what Windows says about the permissions now, rather than that setting them had the effect it should
	remaining, err := findOtherAccounts(dir)
	if err == nil && len(remaining) > 0 {
		err = fmt.Errorf("these accounts still have access: %s", strings.Join(remaining, ", "))
	}
	if err != nil {
		return nil, formatStateDirRepairError(dir, accounts, err)
	}

	return accounts, nil
}

// findOtherAccounts returns the accounts that can open the state directory or anything inside it, besides SYSTEM and the administrators
// It fails when there is a link inside, so that this is known before any permission is changed
func findOtherAccounts(dir string) ([]string, error) {
	var accounts []string
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		h, err := openNoFollow(path, 0)
		if err != nil {
			return fmt.Errorf("'%s': %w", path, err)
		}
		defer func() {
			_ = windows.CloseHandle(h)
		}()

		owner, others, err := otherAccounts(h)
		if err != nil {
			return fmt.Errorf("'%s': %w", path, err)
		}

		// An owner can always change the permissions, whatever they are
		if owner != "" {
			others = append(others, owner)
		}

		for _, account := range others {
			if !slices.Contains(accounts, account) {
				accounts = append(accounts, account)
			}
		}

		return nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // the callers add what they were doing
	}

	return accounts, nil
}

// resetStateDir sets the permissions of the state directory, which root refers to, to those of sd, and makes everything inside only inherit them
func resetStateDir(dir string, root windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	// The DACL is empty rather than missing, since a missing DACL would let everyone in
	inheritSD, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	inheritDACL, _, err := inheritSD.DACL()
	if err != nil {
		return fmt.Errorf("failed to build the permissions of the state directory: %w", err)
	}

	r := &stateDirResetter{
		lockedSD:    sd,
		owner:       owner,
		inheritDACL: inheritDACL,
	}

	// The directory comes first, so that nobody else can add or replace anything in it while the rest is done
	err = r.lock(root)
	if err != nil {
		return err
	}

	return r.resetEntries(dir)
}

// stateDirResetter resets the permissions of what is inside the state directory
type stateDirResetter struct {
	// Owner and permissions of the state directory itself
	lockedSD *windows.SECURITY_DESCRIPTOR

	// Owner of everything inside, and the empty DACL that leaves only what is inherited
	owner       *windows.SID
	inheritDACL *windows.ACL
}

// lock gives the folder h refers to the permissions of the state directory, and leaves what is inside the folder alone
// SetSecurityInfo would also update everything below the folder by its path, including links that other accounts may have put there, and that were not checked yet
func (r *stateDirResetter) lock(h windows.Handle) error {
	err := windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, r.lockedSD)
	if err != nil {
		return fmt.Errorf("failed to set the permissions of the folder: %w", err)
	}

	return nil
}

// resetEntries resets everything inside dir, which has to be locked already
func (r *stateDirResetter) resetEntries(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("failed to list the folder: %w", err)
	}

	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())

		err = r.resetEntry(path, entry.IsDir())
		if err != nil {
			return fmt.Errorf("'%s': %w", path, err)
		}
	}

	return nil
}

// resetEntry makes a file or a folder, with everything inside it, belong to the administrators and have only the permissions it inherits
func (r *stateDirResetter) resetEntry(path string, isDir bool) error {
	// The folder that path is in is locked by now, so this handle does not need to keep anything from being renamed
	h, err := openNoFollow(path, 0)
	if err != nil {
		return err
	}
	defer func() {
		_ = windows.CloseHandle(h)
	}()

	// SetSecurityInfo below also updates what is inside a folder, so that has to be checked and reset first, with nobody else able to change it anymore
	if isDir {
		err = r.lock(h)
		if err != nil {
			return err
		}

		err = r.resetEntries(path)
		if err != nil {
			return err
		}
	}

	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, r.owner, nil, r.inheritDACL, nil)
	if err != nil {
		return fmt.Errorf("failed to set the permissions: %w", err)
	}

	return nil
}

// openNoFollow opens path itself, rather than what it leads to when it is a link, with the access asked for and the access to change its owner and permissions
// It returns an error for a link or any other reparse point, since the service would follow it, and for a file with more than one hard link, since its permissions are also those of a file somewhere else
// The handle does not share delete access, which keeps path from being renamed while the handle is open, as long as access includes reading its data or listing it
func openNoFollow(path string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("invalid path: %w", err)
	}

	h, err := windows.CreateFile(name, access|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("failed to open it: %w", err)
	}

	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	switch {
	case err != nil:
		err = fmt.Errorf("failed to read what kind of file it is: %w", err)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		err = errors.New("it is a link, which has to be removed first")
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1:
		err = errors.New("it is a hard link to a file that also exists somewhere else, which has to be removed first")
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}

	return h, nil
}

// otherAccounts returns the accounts that own or can open what h refers to, besides SYSTEM and the administrators
// The owner is empty when it is one of those
func otherAccounts(h windows.Handle) (owner string, others []string, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, fmt.Errorf("failed to read its permissions: %w", err)
	}

	ownerSID, _, err := sd.Owner()
	if err != nil {
		return "", nil, fmt.Errorf("failed to read its owner: %w", err)
	}
	if !isAdminSID(ownerSID) {
		owner = accountName(ownerSID)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return "", nil, fmt.Errorf("failed to read its permissions: %w", err)
	}

	// A null DACL is one that lets everyone in
	if dacl == nil {
		return owner, []string{"Everyone"}, nil
	}

	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		err = windows.GetAce(dacl, uint32(i), &ace)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read its permissions: %w", err)
		}

		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			// The account of an ACE that allows access starts where the SidStart field is
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- this is how the layout of an ACE is read, the SID is not a fixed-size field
			if !isAdminSID(sid) {
				others = append(others, accountName(sid))
			}
		case windows.ACCESS_DENIED_ACE_TYPE:
			// An ACE that denies access only takes it away
		default:
			// The other kinds are not used for the files of tailsocks, so they are reset without looking into whom they let in
			others = append(others, fmt.Sprintf("an unknown account (permission entry of type %d)", ace.Header.AceType))
		}
	}

	return owner, others, nil
}

// isAdminSID reports whether sid is SYSTEM or the Administrators group
func isAdminSID(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// accountName returns the name of the account that sid stands for, or the SID itself when the name cannot be looked up
func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return sid.String()
	case domain == "":
		// Accounts such as CREATOR OWNER have no domain
		return account
	default:
		return domain + `\` + account
	}
}

// checkStateDir refuses a state directory that install-service should not use, before anything is changed
// A link is refused anywhere in the tree, since the service would follow it
// tsnet creates folders of its own next to its state, such as certs and profile-data, so the state directory of an earlier install can hold folders
// Any other state directory only holds files, such as a password file, so a folder in it means that the path is most likely wrong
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
	defer func() {
		_ = m.Disconnect()
	}()

	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("the %s service is not installed", serviceName)
	} else if err != nil {
		return fmt.Errorf("failed to open the service: %w", err)
	}
	defer func() {
		_ = s.Close()
	}()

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

	err = removeEventLogSource(serviceName)
	if err != nil {
		slog.Warn("Failed to remove Windows Event Log source", "error", err)
	}

	fmt.Printf("Stopped and removed the %s service\n", serviceName) //nolint:forbidigo

	return nil
}

// connectServiceManager connects to the Windows service manager, which only administrators are allowed to
func connectServiceManager() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("access denied: run this from an elevated (administrator) terminal")
	} else if err != nil {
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

	h := &serviceHandler{
		opts: opts,
	}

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
func (h *serviceHandler) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	// Open the Windows Event Log if available; failure is non-fatal so the service still runs
	// The error is only logged later on, since there is no logger yet
	evlog, evlogErr := openServiceEventLogger(serviceName)

	// Connect to the ephemeral startup pipe passed by install-service, if any
	var reporter *startupEventReporter
	pipeName := parseStartupPipeArg(args)
	if pipeName != "" {
		dialCtx, cancelDial := context.WithTimeout(context.Background(), startupPipeDialTimeout)
		conn, err := dialStartupPipe(dialCtx, pipeName)
		cancelDial()
		if err != nil {
			slog.Debug("Failed to connect to install-service startup pipe", "error", err)
		} else {
			reporter = newStartupEventReporter(conn)
		}
	}

	observer := &serviceLifecycleObserver{
		reporter: reporter,
		evlog:    evlog,
	}
	defer observer.Close()

	// The context is canceled when the service is asked to stop, which is what makes the proxy shut down
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		err := h.prepare(evlog)
		if err != nil {
			done <- err
			return
		}

		if evlogErr != nil {
			slog.Warn("Service events will not be written to the Windows Event Log", "error", evlogErr)
		}

		done <- runWithObserver(ctx, h.opts, observer)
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
				status <- svc.Status{
					State:    svc.StopPending,
					WaitHint: serviceStopWaitHint,
				}
				cancel()
			}

		case err := <-done:
			observer.OnError(err)
			return h.finish(err)
		}
	}
}

// prepare locks the state directory again if other accounts were given access to it since the service was installed or last started, and then sets up logging
// The log file is usually inside the state directory, so nothing is written to it before the directory is known to be safe
func (h *serviceHandler) prepare(evlog *serviceEventLogger) error {
	stateDir, err := filepath.Abs(h.opts.StateDir)
	if err != nil {
		return fmt.Errorf("failed to resolve --state-dir: %w", err)
	}

	managed, err := isStateDirManaged(stateDir)
	if err != nil {
		return err
	}

	var accounts []string
	if managed {
		accounts, err = lockStateDir(stateDir)
		if err != nil {
			return err
		}
	}

	if len(accounts) > 0 {
		evlog.LogStateDirRepaired(formatStateDirRepairWarning(stateDir, accounts))
	}

	err = setLogger(h.opts.LogFile)
	if err != nil {
		return fmt.Errorf("failed to set up logging: %w", err)
	}

	if len(accounts) > 0 {
		slog.Warn("Other accounts had access to the state directory, so its permissions were reset", "stateDir", stateDir, "accounts", accounts)
	}

	return nil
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
