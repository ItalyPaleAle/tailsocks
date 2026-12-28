package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// TestCheckStateDir verifies which state directories install-service agrees to take over
func TestCheckStateDir(t *testing.T) {
	dir := t.TempDir()

	// A folder that does not exist yet, an empty one, and one that only holds files, such as a password file, are all accepted
	err := checkStateDir(filepath.Join(dir, "missing"))
	require.NoError(t, err)

	empty := filepath.Join(dir, "empty")
	err = os.Mkdir(empty, 0o700)
	require.NoError(t, err)
	err = checkStateDir(empty)
	require.NoError(t, err)

	files := filepath.Join(dir, "files")
	err = os.Mkdir(files, 0o700)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(files, "password.txt"), nil, 0o600)
	require.NoError(t, err)
	err = checkStateDir(files)
	require.NoError(t, err)

	// Without the state of an earlier run, a folder inside is refused, since the whole tree under it would be locked
	tree := filepath.Join(dir, "tree")
	err = os.MkdirAll(filepath.Join(tree, "sub"), 0o700)
	require.NoError(t, err)
	err = checkStateDir(tree)
	require.ErrorContains(t, err, "holds the folder 'sub', but no tailscaled.state")

	// The state directory of an earlier run is accepted with the folders that tsnet creates next to its state
	used := filepath.Join(dir, "used")
	err = os.MkdirAll(filepath.Join(used, "certs"), 0o700)
	require.NoError(t, err)
	err = os.MkdirAll(filepath.Join(used, "profile-data"), 0o700)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(used, tsnetStateFile), nil, 0o600)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(used, "certs", "node.crt"), nil, 0o600)
	require.NoError(t, err)
	err = checkStateDir(used)
	require.NoError(t, err)

	// A link is refused as the state directory, and anywhere inside it
	junction := filepath.Join(dir, "junction")
	createJunction(t, junction, empty)
	err = checkStateDir(junction)
	require.ErrorContains(t, err, "is a link or a file")

	createJunction(t, filepath.Join(files, "linked"), empty)
	err = checkStateDir(files)
	require.ErrorContains(t, err, "holds 'linked', which is a link")

	createJunction(t, filepath.Join(used, "certs", "linked"), empty)
	err = checkStateDir(used)
	require.ErrorContains(t, err, "holds '"+filepath.Join("certs", "linked")+"', which is a link")
}

// createJunction creates a directory junction, which unlike a symbolic link does not need an elevated process
func createJunction(t *testing.T, link string, target string) {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", link, target).CombinedOutput() // #nosec G204 -- both paths are test folders
	require.NoError(t, err, string(out))
}

// TestCheckStateDirLocation verifies that the state directory has to be right inside C:\ProgramData, whatever the case of the path
func TestCheckStateDirLocation(t *testing.T) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	require.NoError(t, err)

	err = checkStateDirLocation(filepath.Join(programData, "tailsocks"))
	require.NoError(t, err)

	err = checkStateDirLocation(strings.ToUpper(filepath.Join(programData, "tailsocks")))
	require.NoError(t, err)

	for _, dir := range []string{programData, filepath.Join(programData, "tailsocks", "state"), t.TempDir()} {
		err = checkStateDirLocation(dir)
		require.ErrorContains(t, err, "right inside", dir)
	}
}

// TestOpenNoFollow verifies that a junction is refused rather than followed, and that an open directory cannot be renamed
// Renaming it would let something else take its place between a check and a change
func TestOpenNoFollow(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "state")
	err := os.Mkdir(dir, 0o700)
	require.NoError(t, err)

	junction := filepath.Join(parent, "junction")
	createJunction(t, junction, dir)

	_, err = openNoFollow(junction, windows.FILE_LIST_DIRECTORY)
	require.ErrorContains(t, err, "it is a link")

	h, err := openNoFollow(dir, windows.FILE_LIST_DIRECTORY)
	require.NoError(t, err)

	moved := filepath.Join(parent, "moved")
	err = os.Rename(dir, moved)
	require.Error(t, err)

	err = windows.CloseHandle(h)
	require.NoError(t, err)

	err = os.Rename(dir, moved)
	require.NoError(t, err)
}

// TestLockStateDir verifies that a missing state directory is created owned by the administrators, with access only for them and SYSTEM
// It also verifies that when others are let into something inside it, their access is removed and they are reported, and that nothing is reported or changed when there is nothing to fix
func TestLockStateDir(t *testing.T) {
	requireElevated(t)

	dir := filepath.Join(t.TempDir(), "state")
	accounts, err := lockStateDir(dir)
	require.NoError(t, err)
	assert.Empty(t, accounts)

	// The directory has a protected DACL of its own from the moment it exists
	assert.Contains(t, assertLocked(t, dir, false), "D:P")

	stateFile := filepath.Join(dir, tsnetStateFile)
	err = os.WriteFile(stateFile, nil, 0o600)
	require.NoError(t, err)

	// tsnet keeps folders of its own next to its state, such as certs
	certsDir := filepath.Join(dir, "certs")
	err = os.Mkdir(certsDir, 0o700)
	require.NoError(t, err)

	certFile := filepath.Join(certsDir, "node.crt")
	err = os.WriteFile(certFile, nil, 0o600)
	require.NoError(t, err)

	// What was added starts out owned by the administrator who added it, with an explicit grant for every user
	user := currentUser(t)
	for _, path := range []string{stateFile, certsDir, certFile} {
		setSecurity(t, path, "O:"+user.String()+"D:P(A;;FA;;;BU)")

		// Before the directory is locked again they all fail the checks below, so passing them afterwards is the doing of lockStateDir
		before := securityOf(t, path)
		require.NotContains(t, before, "O:BA")
		require.Contains(t, before, ";;;BU)")
	}

	accounts, err = lockStateDir(dir)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{accountName(wellKnownSID(t, windows.WinBuiltinUsersSid)), accountName(user)}, accounts)

	// The directory keeps its protected DACL, while everything inside it only inherits
	assert.Contains(t, assertLocked(t, dir, false), "D:P")
	assertLocked(t, stateFile, true)
	assertLocked(t, certsDir, true)
	assertLocked(t, certFile, true)

	// Locking it once more has nothing to fix, or to warn about
	before := map[string]string{}
	for _, path := range []string{dir, stateFile, certsDir, certFile} {
		before[path] = securityOf(t, path)
	}

	accounts, err = lockStateDir(dir)
	require.NoError(t, err)
	assert.Empty(t, accounts)
	for path, want := range before {
		assert.Equal(t, want, securityOf(t, path), path)
	}
}

// TestLockStateDirExplorer verifies that an account that was given access to the folder and everything in it, as Windows Explorer does after a click on Continue, loses it again
// The files inside inherit again afterwards, so that opening the folder in Explorer the next time also gives access to them
func TestLockStateDirExplorer(t *testing.T) {
	requireElevated(t)

	dir, stateFile := newLockedStateDir(t)
	grantUsers(t, dir)
	require.Contains(t, securityOf(t, stateFile), ";;;BU)")

	accounts, err := lockStateDir(dir)
	require.NoError(t, err)
	assert.Equal(t, []string{accountName(wellKnownSID(t, windows.WinBuiltinUsersSid))}, accounts)

	assert.Contains(t, assertLocked(t, dir, false), "D:P")
	assertLocked(t, stateFile, true)
}

// TestLockStateDirWithoutAccess verifies that the permissions are also fixed when they leave out the administrators and SYSTEM, or are missing, which lets everyone in
func TestLockStateDirWithoutAccess(t *testing.T) {
	requireElevated(t)

	guests := accountName(wellKnownSID(t, windows.WinBuiltinGuestsSid))
	tests := map[string]struct {
		sddl string
		want string
	}{
		"only another account": {sddl: "O:BAD:P(A;OICI;FA;;;BG)", want: guests},
		"no DACL":              {sddl: "O:BAD:NO_ACCESS_CONTROL", want: "Everyone"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir, stateFile := newLockedStateDir(t)
			certsDir := filepath.Join(dir, "certs")
			err := os.Mkdir(certsDir, 0o700)
			require.NoError(t, err)

			for _, path := range []string{stateFile, certsDir, dir} {
				setSecurity(t, path, tc.sddl)
			}

			accounts, err := lockStateDir(dir)
			require.NoError(t, err)
			assert.Equal(t, []string{tc.want}, accounts)

			assert.Contains(t, assertLocked(t, dir, false), "D:P")
			assertLocked(t, stateFile, true)
			assertLocked(t, certsDir, true)
		})
	}
}

// TestLockStateDirRefusesOwner verifies that a folder that belongs to another account is refused and left as it was
// Any user can create a folder in C:\ProgramData, with a Tailscale state of their choice in it
func TestLockStateDirRefusesOwner(t *testing.T) {
	requireElevated(t)

	dir, _ := newLockedStateDir(t)
	user := currentUser(t)
	setSecurity(t, dir, "O:"+user.String()+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	before := securityOf(t, dir)

	accounts, err := lockStateDir(dir)
	require.ErrorContains(t, err, "belongs to "+accountName(user))
	require.ErrorContains(t, err, "icacls")
	assert.Empty(t, accounts)
	assert.Equal(t, before, securityOf(t, dir))
}

// TestLockStateDirRefusesLinks verifies that a link inside the state directory is refused before any permission is changed, neither on this side of the link nor on the other
func TestLockStateDirRefusesLinks(t *testing.T) {
	requireElevated(t)

	tests := map[string]struct {
		link    func(t *testing.T, link string, target string)
		file    bool
		wantErr string
	}{
		"junction": {
			link:    createJunction,
			wantErr: "it is a link",
		},
		"hard link": {
			link: func(t *testing.T, link string, target string) {
				t.Helper()

				err := os.Link(target, link)
				require.NoError(t, err)
			},
			file:    true,
			wantErr: "it is a hard link",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir, _ := newLockedStateDir(t)

			target := filepath.Join(t.TempDir(), "target")
			var err error
			if tc.file {
				err = os.WriteFile(target, nil, 0o600)
			} else {
				err = os.Mkdir(target, 0o700)
			}
			require.NoError(t, err)

			tc.link(t, filepath.Join(dir, "linked"), target)
			setSecurity(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)")
			beforeDir := securityOf(t, dir)
			beforeTarget := securityOf(t, target)

			accounts, err := lockStateDir(dir)
			require.ErrorContains(t, err, "linked")
			require.ErrorContains(t, err, tc.wantErr)
			assert.Empty(t, accounts)
			assert.Equal(t, beforeDir, securityOf(t, dir))
			assert.Equal(t, beforeTarget, securityOf(t, target))
		})
	}
}

// TestIsStateDirManaged verifies that a service that does not run as LocalSystem leaves the permissions of its state directory alone, even in C:\ProgramData
func TestIsStateDirManaged(t *testing.T) {
	if currentUser(t).IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("needs a process that does not run as LocalSystem")
	}

	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	require.NoError(t, err)

	managed, err := isStateDirManaged(filepath.Join(programData, "tailsocks"))
	require.NoError(t, err)
	assert.False(t, managed)
}

// requireElevated skips the test unless the process is elevated
// Only an elevated process can make the Administrators group the owner of a file, or get the privileges that lockStateDir uses
func requireElevated(t *testing.T) {
	t.Helper()

	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
}

// newLockedStateDir creates a state directory the way install-service does, with a state file in it, and returns the path of both
func newLockedStateDir(t *testing.T) (dir string, stateFile string) {
	t.Helper()

	dir = filepath.Join(t.TempDir(), "state")
	_, err := lockStateDir(dir)
	require.NoError(t, err)

	stateFile = filepath.Join(dir, tsnetStateFile)
	err = os.WriteFile(stateFile, nil, 0o600)
	require.NoError(t, err)

	// Whether a new file belongs to the administrators or to the account that created it depends on the settings of the machine, and this leaves only the former
	_, err = lockStateDir(dir)
	require.NoError(t, err)

	return dir, stateFile
}

// currentUser returns the account that runs the test
func currentUser(t *testing.T) *windows.SID {
	t.Helper()

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)

	return user.User.Sid
}

// wellKnownSID returns the SID of a built-in account, whose name depends on the language of Windows
func wellKnownSID(t *testing.T, sidType windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()

	sid, err := windows.CreateWellKnownSid(sidType)
	require.NoError(t, err)

	return sid
}

// setSecurity sets the protected DACL of path, and its owner when there is one, from an SDDL string
// Unlike icacls it leaves what is inside a folder as it is, so that each test controls what every file starts out with
func setSecurity(t *testing.T, path string, sddl string) {
	t.Helper()

	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)

	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if strings.HasPrefix(sddl, "O:") {
		info |= windows.OWNER_SECURITY_INFORMATION
	}

	h, err := openNoFollow(path, 0)
	require.NoError(t, err)
	defer func() {
		_ = windows.CloseHandle(h)
	}()

	err = windows.SetKernelObjectSecurity(h, info, sd)
	require.NoError(t, err)
}

// grantUsers gives every user full access to a folder and everything in it, like Windows Explorer does for one account after a click on Continue
func grantUsers(t *testing.T, dir string) {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "icacls", dir, "/grant", "*S-1-5-32-545:(OI)(CI)F").CombinedOutput() // #nosec G204 -- the path is a test folder
	require.NoError(t, err, string(out))
	require.Contains(t, securityOf(t, dir), ";;;BU)")
}

// securityOf returns the owner and the DACL of path as an SDDL string
func securityOf(t *testing.T, path string) string {
	t.Helper()

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)

	return sd.String()
}

// sddlACE matches each ACE of an SDDL string, such as "(A;OICI;FA;;;SY)"
var sddlACE = regexp.MustCompile(`\(([^)]*)\)`)

// assertLocked checks that path belongs to the Administrators group, and that only SYSTEM and the administrators have access to it
// It returns the security descriptor of path as an SDDL string
func assertLocked(t *testing.T, path string, inherited bool) string {
	t.Helper()

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)

	sddl := sd.String()
	t.Logf("%s: %s", path, sddl)
	assert.True(t, strings.HasPrefix(sddl, "O:BAD:"), "owner of %s: %s", path, sddl)

	// The fields of an ACE are its type, flags, rights, two object GUIDs and the account it applies to
	aces := sddlACE.FindAllStringSubmatch(sddl, -1)
	trustees := make([]string, 0, len(aces))
	for _, ace := range aces {
		fields := strings.Split(ace[1], ";")
		require.Len(t, fields, 6, ace[0])

		trustees = append(trustees, fields[5])
		assert.Equal(t, inherited, strings.Contains(fields[1], "ID"), "inheritance of %s on %s", ace[0], path)
	}
	assert.ElementsMatch(t, []string{"SY", "BA"}, trustees, sddl)

	return sddl
}
