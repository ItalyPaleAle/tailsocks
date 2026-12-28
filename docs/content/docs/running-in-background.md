---
title: "Running in the Background"
weight: 50
---

You can run TailSocks as a system service that runs in the background.

- On Linux and macOS, **log in once before you set it up**: run TailSocks in a terminal with the `--state-dir` you plan to use for the service, finish the login, then stop it with Ctrl+C. The service reuses the login saved in that directory.
- On Windows you install the service first and log in afterwards, as described below.

## macOS

On macOS, use a launchd agent: save this as `/Users/[you]/Library/LaunchAgents/com.italypaleale.tailsocks.plist`, with the paths changed to match your setup (launchd needs absolute paths and doesn't expand `~`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.italypaleale.tailsocks</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/tailsocks</string>
    <string>--exit-node</string>
    <string>home-server</string>
    <string>--state-dir</string>
    <string>/Users/[you]/.tailsocks</string>
    <string>--log-file</string>
    <string>tailsocks.log</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/[you]/.tailsocks/launchd.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/[you]/.tailsocks/launchd.log</string>
</dict>
</plist>
```

Then load it:

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.italypaleale.tailsocks.plist
```

Logs go to `tailsocks.log` in the state directory, which TailSocks rotates at 10 MB. `launchd.log` only gets what is printed outside of it, such as an error in the flags or a crash. To stop TailSocks and remove it from launchd, run `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.italypaleale.tailsocks.plist`.

> launchd agents start when you log in, not when the machine boots.

## Windows

TailSocks can install itself as a Windows service, which runs as LocalSystem. For that reason `install-service` only accepts an executable in a folder under `C:\Program Files`, where only administrators can change it. Copy `tailsocks.exe` to a folder such as `C:\Program Files\TailSocks`, open a terminal **as administrator**, and run `install-service` followed by the flags you would use to run TailSocks normally:

```powershell
& 'C:\Program Files\TailSocks\tailsocks.exe' install-service --exit-node home-server --state-dir C:\ProgramData\tailsocks
```

The flags are checked like in a normal run, then the service is installed and started. It starts automatically at boot (delayed, so the network is up first), and is restarted if it fails, after 5, 10, 30 and then 60 seconds.

If the node is not logged in yet, `install-service` waits briefly and prints the interactive Tailscale login URL directly in the terminal. Open that URL in a browser, and the service connects on its own once the login is done. If the node is already authenticated, `install-service` confirms that the service is running and connected.

### Viewing service events and re-authenticating

The Windows service writes key lifecycle events — initial login URLs, authentication expiration and re-authentication URLs, authentication recovery, warnings about access to the state directory, and startup errors — to the Windows **Application** Event Log under the source `tailsocks`.

To view recent events from PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='tailsocks'} -MaxEvents 20 | Format-List TimeCreated, LevelDisplayName, Message
```

You can also open **Event Viewer** → **Windows Logs** → **Application** and filter by source `tailsocks`.

If the node's Tailscale key expires later, the service logs a warning with a new login URL to the Application Event Log. Open that URL in a browser and the service reconnects automatically — no need to reinstall the service or enable `--log-file`.

If you also want full JSON logs on disk (for example while troubleshooting), pass `--log-file`: just a file name such as `tailsocks.log` creates it inside `--state-dir` (a path with a folder also works, as long as it is inside the state directory). When the file reaches 10 MB it is renamed to `tailsocks.log.old`, replacing the previous one. Note that Tailscale still keeps a log buffer of its own in the state directory (`tailscaled.log1.txt` and `tailscaled.log2.txt`), which `--log-file` does not control.

### Notes

- `--state-dir` has to be a folder right inside `C:\ProgramData`, such as `C:\ProgramData\tailsocks`. The service runs as LocalSystem, so no other user may be able to rename a folder on the way to its state, and in `C:\ProgramData` they can't. Pass it explicitly as above.
- The state directory holds the keys of the node, so only `SYSTEM` and the `Administrators` group have access to it. If you open it in Windows Explorer and click *Continue*, Windows gives your user account, and every program you run, access to the folder. That is fine for a quick look at the logs. When you are done, run `Restart-Service tailsocks` from an administrator terminal to remove that access again.
- TailSocks checks the permissions of the state directory each time the service starts, and when you run `install-service`. If other accounts have access, it removes it and shows a warning that names them: `install-service` prints it, and the service writes it to the Application Event Log. If you don't recognize an account, see [Troubleshooting](/docs/troubleshooting#windows-warning-about-access-to-the-state-directory).
- TailSocks refuses a state directory that belongs to another user, or that has a link inside.
- A `tailsocks` run from a terminal that is not elevated can't use `--state-dir`. When you install again, `install-service` also refuses a state directory with folders but no `tailscaled.state` from an earlier run.
- The service doesn't run as you, so it doesn't see your environment variables or your home folder. For that reason `install-service` refuses `--oauth2`, an auth key in `TS_AUTHKEY`, `--auth-password -` and `--experimental-tailcat -`.
- The flags are stored in the configuration of the service, which every user of the machine can read, so `install-service` also refuses `--authkey` and a password passed directly to `--auth-password`. Put the password in a file and pass `--auth-password @path/to/file`. That file, the one you pass to `--experimental-tailcat @path/to/file`, and the one you pass to `--tailcat-key` have to be inside the state directory, so that only administrators can read or change them. The state directory only exists after the first `install-service`, which stops when the file is missing: write the file into the state directory from the same administrator terminal, then run `install-service` again.
- To update TailSocks, run `Stop-Service tailsocks`, replace the file at the path the service was installed from, then run `Start-Service tailsocks`.

To change the flags, remove the service and install it again. `uninstall-service` stops the service, waits for it to finish, and deletes it:

```powershell
& 'C:\Program Files\TailSocks\tailsocks.exe' uninstall-service
```

## Linux

Use a systemd unit. Save this as `/etc/systemd/system/tailsocks.service`, with the path of the binary, the flags, and the state directory changed to match your setup:

```ini
[Unit]
Description=TailSocks
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/tailsocks --exit-node home-server --state-dir /var/lib/tailsocks
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then enable and start it:

```sh
sudo systemctl enable --now tailsocks
```

To look at logs, run `journalctl -u tailsocks`.
