---
title: "Quickstart"
weight: 10
---

Install TailSocks and route your first application through a Tailscale exit node.

## Installation

### Pre-built binaries

You can download the latest version of TailSocks from the [**Releases page**](https://github.com/italypaleale/tailsocks/releases).

Fetch the correct archive for your system and architecture, then extract the files and copy the `tailsocks` binary to `/usr/local/bin` or another folder.

> **Mac users:** binaries are not signed by Apple and you may get a security warning when trying to run them on your Mac.
>
> To fix this, run this command: `xattr -rc path/to/tailsocks`

### Using Docker/Podman

You can run TailSocks as a Docker/Podman container. Container images are available for Linux and support amd64, arm64, and armv7/armhf.

```sh
# For podman, replace "docker run" with "podman run"
docker run \
  -d \
  --rm \
  -p 127.0.0.1:5040:5040 \
  -v tailsocks-state:/data \
  ghcr.io/italypaleale/tailsocks:1 \
  --socks-addr 0.0.0.0:5040 \
  --exit-node home-server
```

To expose the HTTP proxy too, add `-p 127.0.0.1:5041:5041` and `--http-addr 0.0.0.0:5041`.

The container's working directory is `/data`, where TailSocks writes its state (`/data/tsnet-state`) by default. Mount a volume there to persist the node identity across restarts, otherwise the node re-registers each time.

> TailSocks follows semver for versioning. The command above uses the latest version in the 1.x branch. We do not publish a container image tagged "latest".

### Build from source

Using `go install`:

```sh
go install github.com/italypaleale/tailsocks@latest
```

Or clone from the Git repo:

```sh
git clone https://github.com/italypaleale/tailsocks
cd tailsocks
go build -o tailsocks
```

## Quick Start

1. **Start TailSocks with an exit node:**

   ```sh
   tailsocks --exit-node my-exit-node
   ```

   The exit node can be specified as:

   - An IP address (e.g., `100.64.1.2`)
   - A MagicDNS name (e.g., `my-exit-node`)

2. **Configure your application** to use the SOCKS5 proxy at `127.0.0.1:5040`.

Your application traffic will now route through the specified Tailscale exit node.

If your application only supports HTTP proxies, start TailSocks with `--http-addr 127.0.0.1:5041` and point it there instead. See [HTTP Proxy](/docs/proxies-and-forwarding#http-proxy).

## Next steps

- [Proxies and Port Forwarding](/docs/proxies-and-forwarding): SOCKS5, HTTP proxy, proxy authentication, and TCP port forwarding
- [Authentication](/docs/authentication): Tailscale auth keys, OAuth2 credentials, and custom control servers
- [Configuring Applications](/docs/configuring-applications): browser and CLI examples
- [Running in the Background](/docs/running-in-background): run TailSocks as a macOS, Windows, or Linux service
- [tailcat Mode](/docs/tailcat): connect through a tailcat server without joining a tailnet
