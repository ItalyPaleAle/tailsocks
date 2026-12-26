---
title: "Running without a Tailnet (tailcat)"
nav_title: "tailcat Mode"
weight: 60
---

TailSocks can also route traffic through a [tailcat](https://github.com/tailscale/tailcat) server instead of joining a tailnet. Tailscale's data plane (WireGuard over DERP) does the work, but there is no control plane involved, so no Tailscale account or auth key. The tailcat server itself is the exit node.

> **Experimental.** tailcat makes no stability promises about its CLI or its wire format, so this mode may need breaking changes to keep up. Joining a tailnet remains the default and the supported path.

## On the server

Start tailcat as an exit node on the machine you want traffic to come out of, and restrict it to the client that will use it:

```sh
# Print the client's public key by starting TailSocks once (see below), then:
tailcat serve --allow="nodekey:cfb6bf...ddfd16" exit-node
```

tailcat prints a connection token to stdout: that token is all a client needs.

> **Warning:** a tailcat exit node forwards TCP, and since tailcat v0.7.0 also UDP, to *any* destination a client asks for, including its own LAN and its loopback interface. The token is a bearer credential: anyone holding it gets an unauthenticated route into that network. Always pass `--allow` with the public keys you intend to serve. There is no equivalent of Tailscale ACLs here.

## On the client

```sh
tailsocks --experimental-tailcat tc0oFwWCAOtDhylzp4vlxCiTg8bka4p7BGTkDR...
```

TailSocks logs the public key it presents on startup, which is what goes into the server's `--allow`:

```text
level=INFO msg="Connecting to tailcat server" clientPublicKey=nodekey:cfb6bf...ddfd16 keyFile=./tsnet-state/tailcat-key.json tailcatVersion=v0.0.0-20260827014119-c04c5afee401
```

`tailcatVersion` is the tailcat version TailSocks was built with. Since tailcat is experimental and does not promise a stable wire format (yet), it is the first thing to compare against the server when a handshake fails.

The SOCKS5 proxy, the HTTP proxy, and `--tcp` port forwards all work exactly as they do in tailnet mode.

## Passing the token

The token is a bearer credential, and command-line arguments are readable by other users on most systems. `--experimental-tailcat` accepts four forms:

```sh
# The token itself
tailsocks --experimental-tailcat tc0oFwWCAOtDhylz...

# A file holding it
tailsocks --experimental-tailcat @/etc/tailsocks/token

# The TAILSOCKS_TAILCAT_TOKEN environment variable
TAILSOCKS_TAILCAT_TOKEN=tc0oFwWCAOtDhylz... tailsocks --experimental-tailcat -

# A DNS name whose "tailcat=" TXT record holds it, the same convention tailcat's own CLI uses
tailsocks --experimental-tailcat exit.example.com
```

## Client identity

The server's `--allow` list is keyed on the client's public key, so TailSocks persists a private key and reuses it across restarts.
By default it lives at `tailcat-key.json` inside `--state-dir`, and it is created on first run.

```sh
# Keep it somewhere specific
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-key /etc/tailsocks/client.private.json

# Or use a throwaway identity, which the server has to allow anew every time
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-key new
```

The file format matches tailcat's own key files, so an existing one can be used directly:

```sh
tailcat genkey --client
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-key ~/.config/tailcat/keys/client-default.private.json
```

## DNS

Because there is no Tailscale MagicDNS without a control plane, names are resolved by querying a DNS server through the tunnel.
The lookup happens on the exit node's side of the connection, for both privacy and performance reasons.

```sh
# Default
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-dns 1.1.1.1:53

# Use the exit node's own resolver, reached through its loopback interface
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-dns 127.0.0.53:53

# Use a resolver on the exit node's LAN, which also resolves its private names
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-dns 192.168.1.1:53

# Or resolve locally instead, which leaks every hostname to your own network
tailsocks --experimental-tailcat @/etc/tailsocks/token --local-dns
```

`--tailcat-dns` takes an `ip:port` pair rather than a name.

## Differences from tailnet mode

| | Tailnet mode | tailcat mode |
| --- | --- | --- |
| SOCKS5, HTTP proxy, TCP forwarding | Yes | Yes |
| Setup | Tailscale account, auth key or OAuth2 | A token |
| Choosing an exit node | `--exit-node`, any node in the tailnet | Implicit: the server the token points at |
| MagicDNS and short names | Yes | No (no control plane) |
| Remote DNS | Tailnet DNS | DNS through the tunnel |
| Reaching other peers | The whole tailnet | Only the server, and whatever it forwards to |
| Access control | Tailnet ACLs, device approval, tailnet lock | The server's `--allow` list |
| LAN access on the exit node | `--exit-node-allow-lan-access` | Always on, not configurable |
| UDP | Not supported | Not supported |

## Custom DERP

The client reaches the server through a DERP relay, then upgrades to a direct path where the network allows it. To use your own relays instead of Tailscale's public ones, point both sides at your own DERP map:

```sh
# Server
tailcat --serve=exit-node --derpmap-url https://derp.example.com/derpmap.json

# Client
tailsocks --experimental-tailcat @/etc/tailsocks/token --tailcat-derpmap-url https://derp.example.com/derpmap.json
```

Since tailcat v0.6.0, `--derpmap-url` on the server also defaults from the `TAILCAT_DERPMAP_URL` environment variable, so it doesn't have to be passed on the command line.
