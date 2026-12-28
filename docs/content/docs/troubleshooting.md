---
title: "Troubleshooting"
weight: 80
---

## TailSocks won't start

- Ensure the exit node name or IP is correct
- Check that you have permission to use the exit node in your Tailscale settings
- Verify your Tailscale authentication is valid

## Traffic not routing through exit node

- Confirm your application is properly configured to use the SOCKS5 or HTTP proxy
- Check that the proxy address and port match TailSocks' listen address
- Verify the exit node is online and accessible
- Check Tailscale ACL to ensure that your node can use the exit node (destination name is `autogroup:internet`)

## Tailscale MagicDNS isn't working

- Ensure that you have configured your application to use the DNS resolver over the SOCKS5 proxy. For example, curl requires the use of `socks5h://` as protocol. This does not apply to the HTTP proxy, which always resolves names on the TailSocks side
- Ensure that MagicDNS is enabled in your Tailnet
- Ensure that TailSocks is not running with the `--local-dns` flag

## Can't access LAN resources

- Use the `--exit-node-allow-lan-access` flag. In tailcat mode the exit node always reaches its own LAN, so there is nothing to enable

## tailcat handshake times out

- If the server runs with `--allow`, check that the `clientPublicKey` TailSocks logs on startup is on its list. A server ignores clients it does not allow, so the failure looks like a timeout rather than a rejection
- Check for a version mismatch. tailcat makes no wire-format stability promises, so a client and a server built from different commits may not be able to talk to each other. TailSocks logs the version it was built with as `tailcatVersion` when connecting; tailcat has no version command of its own, so read the server's with `go version -m $(which tailcat)` and compare the `github.com/tailscale/tailcat` line
- Check that the token is current: a server started without `--key` generates a new identity on every run, which invalidates the previous token. Use `tailcat genkey` on the server for a stable one
- Both sides need to reach the same DERP relay. If either is behind a strict egress filter, allow outbound HTTPS to the relays in the DERP map

## Names don't resolve in tailcat mode

- The DNS server given to `--tailcat-dns` has to be reachable *from the exit node* and has to answer over TCP. Most resolvers do, but some LAN devices only listen on UDP
- Try `--local-dns` to confirm the tunnel itself is working, then fix the resolver separately

## Windows: warning about access to the state directory

TailSocks warns when accounts other than `SYSTEM` and the administrators had access to `--state-dir`, after removing that access.

- If the warning names your own account, you most likely opened the folder in Windows Explorer and clicked *Continue*. The permissions have been fixed automatically.
- If it names `BUILTIN\Users`, you most likely created the folder yourself before running `install-service`.
- If you don't recognize an account, it may have copied the keys of the node or changed its files. Remove the node from your tailnet, run `uninstall-service`, delete the folder, then install the service again.

## Windows: `--state-dir` is refused

TailSocks does not use a state directory that it can't make safe, and the error says why:

- The folder belongs to another user.  
  Any user can create a folder in `C:\ProgramData`, so check that you trust what is in it. To keep your existing Tailscale state, make the administrators its owner from an administrator terminal, then try again:

  ```powershell
  icacls "C:\ProgramData\tailsocks" /setowner "*S-1-5-32-544"
  ```

- There is a link inside the folder.  
  Remove the link, then try again

In both cases you can also delete the folder to start fresh with a new Tailscale login. When the service itself can't start, the error is in the Windows Application Event Log.

## Windows: Service stopped connecting or authentication expired

Check the Windows Application Event Log for startup errors or a re-authentication URL:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='tailsocks'} -MaxEvents 20 | Format-List TimeCreated, LevelDisplayName, Message
```

If the node's key expired, open the re-authentication URL shown in the event message in a browser and the service will reconnect automatically.
