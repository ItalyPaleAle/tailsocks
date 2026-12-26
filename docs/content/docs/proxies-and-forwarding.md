---
title: "Proxies and Port Forwarding"
weight: 20
---

TailSocks can expose a local SOCKS5 proxy, an HTTP proxy, and local TCP port forwards, all routing traffic through your chosen exit node.

## SOCKS5 Proxy

```sh
# Use a specific exit node
tailsocks --exit-node home-server

# Use a custom SOCKS5 listen address
tailsocks --exit-node home-server --socks-addr 127.0.0.1:8080

# Allow LAN access while using the exit node
tailsocks --exit-node home-server --exit-node-allow-lan-access
```

### SOCKS5 proxy authentication

By default the SOCKS5 proxy accepts any client. Require a password with `--auth-password` (see [Proxy authentication](#proxy-authentication) below for the ways it can be supplied):

```sh
tailsocks --exit-node home-server --socks-addr 0.0.0.0:5040 --auth-password my-password
```

Clients authenticate with the SOCKS5 username/password method (RFC 1929), using the fixed username `tailsocks`. Most SOCKS5 clients accept credentials embedded in the proxy URL, e.g. `socks5://tailsocks:my-password@127.0.0.1:5040`.

## HTTP Proxy

In addition to SOCKS5, TailSocks can expose an HTTP proxy, which is what tools that read the `http_proxy` and `https_proxy` environment variables expect. It's disabled by default, and you can enable it with the `--http-addr` (or `-p`) flag:

```sh
tailsocks --exit-node home-server --http-addr 127.0.0.1:5041
```

Then point your tools at it:

```sh
export http_proxy=http://127.0.0.1:5041
export https_proxy=http://127.0.0.1:5041
export no_proxy=localhost,127.0.0.1

# Will use your exit node's IP
curl https://api.ipify.org
```

> Note that `https_proxy` points to an `http://` URL too: HTTPS destinations are reached by opening a tunnel through the proxy with the HTTP `CONNECT` method, then negotiating TLS end-to-end with the destination. TailSocks never terminates or inspects TLS. Proxy listeners that speak TLS themselves (`https_proxy=https://…`) are not supported.

Unlike SOCKS5, an HTTP proxy always resolves destination names on the proxy side, so MagicDNS names work without any extra client configuration:

```sh
curl http://internal-service.tailnet --proxy http://127.0.0.1:5041
```

Both proxies can run at the same time and share the same exit node. To run the HTTP proxy alone, disable SOCKS5 by setting its address to an empty value:

```sh
tailsocks --exit-node home-server --http-addr 127.0.0.1:5041 --socks-addr ''
```

> **Warning:** like the SOCKS5 proxy, the HTTP proxy is not authenticated by default. Binding it to a non-loopback address (e.g. `0.0.0.0`) exposes an open proxy to everyone who can reach that address, and TailSocks will log a warning when you do so unless you've configured authentication (see [Proxy authentication](#proxy-authentication) below).

### HTTP proxy authentication

Require a password to use the HTTP proxy with `--auth-password` (see [Proxy authentication](#proxy-authentication) below for the ways it can be supplied):

```sh
tailsocks --exit-node home-server --http-addr 0.0.0.0:5041 --auth-password my-password
```

Clients authenticate with standard HTTP proxy Basic Auth, using the fixed username `tailsocks`, either via credentials embedded in the proxy URL:

```sh
export https_proxy=http://tailsocks:my-password@127.0.0.1:5041
```

Alternatively, use a `Proxy-Authorization` header for tools that take the proxy URL and credentials separately.

Unauthenticated or incorrectly authenticated requests receive a `407 Proxy Authentication Required` response. This applies to both `CONNECT` tunnels and plain requests.

## Proxy authentication

`--auth-password` sets a single password shared by both the SOCKS5 and HTTP proxies. The username is fixed as `tailsocks`. It accepts:

- The password itself: `--auth-password my-password`
- `-`, to read the password from stdin, e.g. `echo -n my-password | tailsocks --exit-node home-server --auth-password -`
- `@path/to/file`, to read the password from a file: `--auth-password @/etc/tailsocks/password`

To pass it via an environment variable, expand it into the flag yourself, e.g. `--auth-password "$MY_PASSWORD"`.

## TCP Port Forwarding

TailSocks can also forward a local TCP port to a remote host, routing the traffic through the selected exit node. This allows forwarding traffic for applications that may not support SOCKS5 proxies.

Use the `--tcp` (or `-t`) flag with a rule in the form `LISTEN=TARGET`:

```sh
# Listen on 127.0.0.1:3900 and forward to test.com:3900 through the exit node
tailsocks --exit-node home-server --tcp 127.0.0.1:3900=test.com:3900
```

- `LISTEN` is the local address to bind to, as `host:port` (e.g. `127.0.0.1:3900`). Use `:3900` or `0.0.0.0:3900` to listen on all interfaces.
- `TARGET` is the remote address to forward to, as `host:port` (e.g. `test.com:3900`). The host may be an IP address or a DNS/MagicDNS name, which is resolved through Tailscale (unless `--local-dns` is set).

The `--tcp` flag can be repeated to forward multiple ports at once:

```sh
tailsocks --exit-node home-server \
  --tcp 127.0.0.1:3900=test.com:3900 \
  --tcp 127.0.0.1:5432=db.internal:5432
```

> **Warning:** forwarded ports are not authenticated. Binding to a non-loopback address (e.g. `0.0.0.0`) exposes the forward to other hosts on your network, and TailSocks will log a warning when you do so.
