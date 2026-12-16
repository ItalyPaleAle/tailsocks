package main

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
	require.NoError(t, checkStateDir(filepath.Join(dir, "missing")))

	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.Mkdir(empty, 0o700))
	require.NoError(t, checkStateDir(empty))

	files := filepath.Join(dir, "files")
	require.NoError(t, os.Mkdir(files, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(files, "password.txt"), nil, 0o600))
	require.NoError(t, checkStateDir(files))

	// Without the state of an earlier run, a folder inside is refused, since the whole tree under it would be locked
	tree := filepath.Join(dir, "tree")
	require.NoError(t, os.MkdirAll(filepath.Join(tree, "sub"), 0o700))
	require.ErrorContains(t, checkStateDir(tree), "holds the folder 'sub', but no tailscaled.state")

	// The state directory of an earlier run is accepted with the folders that tsnet creates next to its state
	used := filepath.Join(dir, "used")
	require.NoError(t, os.MkdirAll(filepath.Join(used, "certs"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(used, "profile-data"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(used, tsnetStateFile), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(used, "certs", "node.crt"), nil, 0o600))
	require.NoError(t, checkStateDir(used))

	// A link is refused as the state directory, and anywhere inside it
	junction := filepath.Join(dir, "junction")
	createJunction(t, junction, empty)
	require.ErrorContains(t, checkStateDir(junction), "is a link or a file")

	createJunction(t, filepath.Join(files, "linked"), empty)
	require.ErrorContains(t, checkStateDir(files), "holds 'linked', which is a link")

	createJunction(t, filepath.Join(used, "certs", "linked"), empty)
	require.ErrorContains(t, checkStateDir(used), "holds '"+filepath.Join("certs", "linked")+"', which is a link")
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

	require.NoError(t, checkStateDirLocation(filepath.Join(programData, "tailsocks")))
	require.NoError(t, checkStateDirLocation(strings.ToUpper(filepath.Join(programData, "tailsocks"))))

	for _, dir := range []string{programData, filepath.Join(programData, "tailsocks", "state"), t.TempDir()} {
		require.ErrorContains(t, checkStateDirLocation(dir), "right inside", dir)
	}
}

// TestOpenNoFollow verifies that a junction is refused rather than followed, and that an open directory cannot be renamed
// Renaming it would let something else take its place between a check and a change
func TestOpenNoFollow(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "state")
	require.NoError(t, os.Mkdir(dir, 0o700))

	junction := filepath.Join(parent, "junction")
	createJunction(t, junction, dir)

	_, err := openNoFollow(junction, windows.FILE_LIST_DIRECTORY)
	require.ErrorContains(t, err, "it is a link")

	h, err := openNoFollow(dir, windows.FILE_LIST_DIRECTORY)
	require.NoError(t, err)

	moved := filepath.Join(parent, "moved")
	require.Error(t, os.Rename(dir, moved))

	require.NoError(t, windows.CloseHandle(h))
	require.NoError(t, os.Rename(dir, moved))
}

// TestLockStateDirRefusesUnlocked verifies that a state directory that exists, but that install-service did not create, is refused and left as it was
// Others may still hold a handle to it, and a handle keeps the access it was opened with after the permissions change
func TestLockStateDirRefusesUnlocked(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, tsnetStateFile), nil, 0o600))

	before := securityOf(t, dir)

	require.ErrorContains(t, lockStateDir(dir), "exists, but")
	assert.Equal(t, before, securityOf(t, dir))
}

// TestLockStateDir verifies that a missing state directory is created owned by the administrators, with access only for them and SYSTEM
// It also verifies that installing again keeps the directory, and resets what an administrator put in it in the meantime
// Only an elevated process can make the Administrators group the owner, so the test is skipped in any other
func TestLockStateDir(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}

	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, lockStateDir(dir))

	// The directory has a protected DACL of its own from the moment it exists
	assert.Contains(t, assertLocked(t, dir, false), "D:P")

	stateFile := filepath.Join(dir, tsnetStateFile)
	require.NoError(t, os.WriteFile(stateFile, nil, 0o600))

	// tsnet keeps folders of its own next to its state, such as certs
	certsDir := filepath.Join(dir, "certs")
	require.NoError(t, os.Mkdir(certsDir, 0o700))

	certFile := filepath.Join(certsDir, "node.crt")
	require.NoError(t, os.WriteFile(certFile, nil, 0o600))

	// What was added starts out owned by the administrator who added it, with an explicit grant for every user
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)

	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;BU)")
	require.NoError(t, err)

	dacl, _, err := sd.DACL()
	require.NoError(t, err)

	for _, path := range []string{stateFile, certsDir, certFile} {
		err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, user.User.Sid, nil, dacl, nil)
		require.NoError(t, err)

		// Before the second install they all fail the checks below, so passing them afterwards is the doing of lockStateDir
		before := securityOf(t, path)
		require.NotContains(t, before, "O:BA")
		require.Contains(t, before, ";;;BU)")
	}

	require.NoError(t, lockStateDir(dir))

	// The directory keeps its protected DACL, while everything inside it only inherits
	assert.Contains(t, assertLocked(t, dir, false), "D:P")
	assertLocked(t, stateFile, true)
	assertLocked(t, certsDir, true)
	assertLocked(t, certFile, true)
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
