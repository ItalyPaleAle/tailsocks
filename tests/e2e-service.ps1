#Requires -Version 7
#Requires -RunAsAdministrator

# End-to-end test of the install-service and uninstall-service subcommands, against the real Windows service manager
# The service is pointed at a login server that does not exist, so it keeps waiting for a login: that is enough to test the commands, and it needs neither secrets nor a tailnet

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Commands that are meant to fail are checked through their exit code
$PSNativeCommandUseErrorActionPreference = $false

$serviceName = 'tailsocks'
$waitTimeoutSec = if ($env:E2E_WAIT_TIMEOUT_SEC) { [int] $env:E2E_WAIT_TIMEOUT_SEC } else { 60 }

if (-not $env:E2E_TAILSOCKS_BIN) {
    throw 'E2E_TAILSOCKS_BIN is required'
}
$builtExe = (Resolve-Path -LiteralPath $env:E2E_TAILSOCKS_BIN).Path

# install-service only accepts an executable under Program Files, and a state directory right inside ProgramData
$testName = "tailsocks-e2e-$PID"
$installDir = Join-Path $env:ProgramFiles $testName
$exe = Join-Path $installDir 'tailsocks.exe'
$stateDir = Join-Path $env:ProgramData $testName
$logFile = Join-Path $stateDir 'tailsocks.log'
$passwordFile = Join-Path $stateDir 'password.txt'

# The built-in Users group, whose name depends on the language of Windows
$usersSid = 'S-1-5-32-545'
$usersName = [System.Security.Principal.SecurityIdentifier]::new($usersSid).Translate([System.Security.Principal.NTAccount]).Value
$testStart = Get-Date

$tailnetFlags = @('--exit-node', 'e2e', '--login-server', 'http://127.0.0.1:1')
$serviceFlags = $tailnetFlags + @('--state-dir', $stateDir, '--auth-password', "@$passwordFile")
# Just a file name, which has to end up in the state directory
$logFlags = @('--log-file', 'tailsocks.log')

function Get-TestService {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
}

function Assert-True([bool] $Condition, [string] $Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Wait-Until([string] $Description, [scriptblock] $Condition) {
    $deadline = (Get-Date).AddSeconds($waitTimeoutSec)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) {
            throw "Timed out after ${waitTimeoutSec}s waiting until $Description"
        }
        Start-Sleep -Milliseconds 500
    }
}

function Invoke-Tailsocks([string] $Path, [string[]] $Arguments) {
    # Each line is turned into a string on its own, since formatting the lines of stderr would wrap them
    $lines = & $Path @Arguments 2>&1 | ForEach-Object { "$_" }

    [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output   = $lines -join "`n"
    }
}

function Assert-Succeeds([string[]] $Arguments, [string[]] $Messages) {
    $result = Invoke-Tailsocks $exe $Arguments
    Assert-True ($result.ExitCode -eq 0) "Expected '$($Arguments[0])' to succeed, but it exited with $($result.ExitCode): $($result.Output)"
    foreach ($message in $Messages) {
        Assert-True ($result.Output.Contains($message)) "Expected the output of '$($Arguments[0])' to contain '$message', but it was: $($result.Output)"
    }
}

function Assert-Refused([string[]] $Arguments, [string] $Message, [string] $Path = $exe) {
    $result = Invoke-Tailsocks $Path $Arguments
    Assert-True ($result.ExitCode -ne 0) "Expected '$($Arguments[0])' to fail with '$Message', but it succeeded: $($result.Output)"
    Assert-True ($result.Output.Contains($Message)) "Expected '$($Arguments[0])' to fail with '$Message', but it failed with: $($result.Output)"
}

function Assert-NotInstalled {
    Assert-True ($null -eq (Get-TestService)) "Expected the $serviceName service not to be installed"
}

function Assert-StateDirLocked {
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $administrators = 'S-1-5-32-544'
    $system = 'S-1-5-18'

    $acl = Get-Acl -LiteralPath $stateDir
    $owner = $acl.GetOwner($sidType).Value
    Assert-True ($owner -eq $administrators) "Expected the state directory to belong to the administrators, but it belongs to $owner"
    Assert-True $acl.AreAccessRulesProtected 'Expected the state directory not to inherit permissions'

    $accounts = @($acl.GetAccessRules($true, $true, $sidType) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Assert-True (($accounts -join ' ') -eq "$system $administrators") "Expected only SYSTEM and the administrators to have access to the state directory, but it is: $accounts"
}

# Gives every user access to the state directory and everything in it, like Windows Explorer does for one account after a click on Continue
function Open-StateDir {
    & icacls.exe $stateDir /grant "*${usersSid}:(OI)(CI)F" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Failed to give the users access to the state directory'
    Assert-True (Test-UsersAccess $passwordFile) 'Expected the users to have access to the files in the state directory'
}

function Test-UsersAccess([string] $Path) {
    $rules = (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    @($rules | Where-Object { $_.IdentityReference.Value -eq $usersSid }).Count -gt 0
}

# Returns the text of the warnings that the service wrote to the Event Log about the permissions of the state directory
function Get-StateDirWarnings {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 5; StartTime = $testStart } -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -eq $serviceName } |
        ForEach-Object { $_.Properties[0].Value }
}

function Wait-Running([int] $PreviousProcessId = 0) {
    Wait-Until 'the service is running' {
        $service = Get-TestService
        $null -ne $service -and $service.State -eq 'Running' -and $service.ProcessId -notin 0, $PreviousProcessId
    }

    (Get-TestService).ProcessId
}

function Wait-Removed([int] $ProcessId) {
    Wait-Until 'the service is removed' { $null -eq (Get-TestService) }
    Wait-Until 'the process of the service has exited' { $null -eq (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue) }
}

# Never touch a service that someone actually uses
if ($null -ne (Get-TestService)) {
    throw "The $serviceName service is already installed on this machine: uninstall it before running this test"
}

# An auth key in the environment makes install-service refuse to run
Remove-Item Env:TS_AUTHKEY, Env:TS_AUTH_KEY -ErrorAction SilentlyContinue

try {
    New-Item -ItemType Directory -Path $installDir | Out-Null
    Copy-Item -LiteralPath $builtExe -Destination $exe

    Write-Host 'Checking what the commands refuse...'

    Assert-Refused @('uninstall-service') 'service is not installed'
    Assert-Refused (@('install-service') + $serviceFlags) 'into a folder under' -Path $builtExe
    Assert-Refused (@('install-service') + $tailnetFlags + @('--state-dir', (Join-Path $installDir 'state'))) 'pass a --state-dir right inside'
    Assert-True (-not (Test-Path -LiteralPath $stateDir)) 'Expected the state directory not to be created by an install that was refused'
    Assert-NotInstalled

    Write-Host 'PASS: installs that are not safe are refused'

    # A missing file stops the install, but leaves the state directory for the file to be written in
    Assert-Refused @('install-service', '--state-dir', $stateDir, '--experimental-tailcat', "@$(Join-Path $stateDir 'token.txt')") 'failed to read the tailcat token'
    Assert-NotInstalled
    Assert-StateDirLocked
    Assert-Refused (@('install-service') + $serviceFlags) 'failed to read --auth-password'
    Assert-NotInstalled

    Write-Host 'PASS: a missing token or password file stops the install'

    Write-Host 'Installing the service...'

    Set-Content -LiteralPath $passwordFile -Value 'e2e-password'
    Assert-Succeeds (@('install-service') + $serviceFlags + $logFlags) "Logs are written to $logFile"
    $processId = Wait-Running
    Assert-StateDirLocked

    $service = Get-TestService
    Assert-True ($service.StartMode -eq 'Auto' -and $service.DelayedAutoStart) "Expected a delayed automatic start, but got '$($service.StartMode)' with DelayedAutoStart=$($service.DelayedAutoStart)"
    Assert-True ($service.StartName -eq 'LocalSystem') "Expected the service to run as LocalSystem, but it runs as '$($service.StartName)'"
    foreach ($part in @($exe, "--state-dir=$stateDir", "--log-file=$logFile", "--auth-password=@$passwordFile")) {
        Assert-True ($service.PathName.Contains($part)) "Expected the command line of the service to contain '$part', but it is: $($service.PathName)"
    }
    Assert-True (-not $service.PathName.Contains('--startup-pipe')) "Expected the permanent command line of the service not to contain --startup-pipe, but it is: $($service.PathName)"
    Assert-True (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$serviceName") 'Expected the Windows Event Log source to be registered'

    # The service manager reports the service as running before the proxy starts, so look for signs that it got further and stayed up
    Wait-Until 'the service writes to its log file' {
        (Test-Path -LiteralPath $logFile) -and (Select-String -LiteralPath $logFile -SimpleMatch '"scope":"tsnet"' -Quiet)
    }
    Start-Sleep -Seconds 5
    Assert-True ((Get-TestService).ProcessId -eq $processId) 'Expected the service to stay up, but it stopped or was restarted'

    Write-Host 'PASS: the service is installed and running'

    Assert-Refused (@('install-service') + $serviceFlags) 'service is already installed'
    Assert-True ((Get-TestService).ProcessId -eq $processId) 'Expected a second install to leave the running service alone'

    Write-Host 'PASS: a second install is refused'

    Write-Host 'Killing the process of the service...'

    & taskkill.exe /F /PID $processId | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Failed to kill the process of the service'
    $processId = Wait-Running -PreviousProcessId $processId

    Write-Host 'PASS: the service is restarted after a failure'

    Write-Host 'Giving other users access to the state directory, then restarting the service...'

    # The service has started twice by now, with nothing to fix
    Assert-True (@(Get-StateDirWarnings).Count -eq 0) "Expected no warning about the state directory yet, but got: $(Get-StateDirWarnings)"

    Open-StateDir
    Restart-Service -Name $serviceName
    $processId = Wait-Running -PreviousProcessId $processId
    Wait-Until 'the service warns about the state directory' { @(Get-StateDirWarnings).Count -gt 0 }
    $warnings = @(Get-StateDirWarnings)
    Assert-True ($warnings.Count -eq 1 -and $warnings[0].Contains($usersName)) "Expected one warning that names '$usersName', but got: $warnings"
    Assert-StateDirLocked
    Assert-True (-not (Test-UsersAccess $passwordFile)) 'Expected the users to lose access to the files in the state directory'

    Start-Sleep -Seconds 5
    Assert-True ((Get-TestService).ProcessId -eq $processId) 'Expected the service to stay up after locking the state directory, but it stopped or was restarted'

    Write-Host 'PASS: the service locks the state directory again when it starts'

    Write-Host 'Uninstalling the service while it runs...'

    Assert-Succeeds @('uninstall-service') "Stopped and removed the $serviceName service"
    Wait-Removed $processId
    Assert-True (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$serviceName")) 'Expected the Windows Event Log source to be removed'
    Assert-True (Test-Path -LiteralPath $passwordFile) 'Expected the state directory to be kept after uninstalling'
    Assert-Refused @('uninstall-service') 'service is not installed'

    Write-Host 'PASS: the service is stopped and removed'

    # Changing the flags means installing again, on top of the state that the first install left
    Write-Host 'Installing again with other flags, and without a log file...'

    Remove-Item -LiteralPath $logFile
    Open-StateDir
    Assert-Succeeds (@('install-service') + $serviceFlags + @('--hostname', 'tailsocks-e2e')) @('Logs are not written to a file', 'Other accounts had access to the state directory', $usersName)
    $processId = Wait-Running
    Assert-StateDirLocked
    Assert-True (-not (Test-UsersAccess $passwordFile)) 'Expected the users to lose access to the files in the state directory'
    $pathName = (Get-TestService).PathName
    Assert-True ($pathName.Contains('--hostname tailsocks-e2e')) 'Expected the command line of the service to have the new flags'
    Assert-True (-not $pathName.Contains('--log-file')) "Expected the command line of the service not to have a log file, but it is: $pathName"

    # Without a log file there is nothing to wait for, so give the service the time to start and write one if it was going to
    Start-Sleep -Seconds 5
    Assert-True ((Get-TestService).ProcessId -eq $processId) 'Expected the service to stay up without a log file, but it stopped or was restarted'
    Assert-True (-not (Test-Path -LiteralPath $logFile)) 'Expected no log file without --log-file'

    Write-Host 'PASS: the service runs without a log file'

    Write-Host 'Uninstalling the service while it is stopped...'

    Stop-Service -Name $serviceName
    Assert-True ((Get-TestService).State -eq 'Stopped') 'Expected the service to stay stopped when asked to stop'
    Assert-Succeeds @('uninstall-service') "Stopped and removed the $serviceName service"
    Wait-Removed $processId

    Write-Host 'PASS: the service can be installed again, and removed while it is stopped'
} catch {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host '--- tailsocks logs ---'
        Get-Content -LiteralPath $logFile -Tail 120 | Write-Host
    }

    throw
} finally {
    if ($null -ne (Get-TestService)) {
        Stop-Service -Name $serviceName -Force -ErrorAction Continue
        & sc.exe delete $serviceName | Write-Host
    }

    foreach ($dir in @($installDir, $stateDir)) {
        if (Test-Path -LiteralPath $dir) {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Continue
        }
    }
}

# Without this, the caller would see the exit code of the last command that was meant to fail
exit 0
