---
title: "TailSocks"
nav_title: "Introduction"
weight: 10
---

Route traffic using a local SOCKS5 or HTTP proxy through a [Tailscale](https://tailscale.com/) exit node or a [tailcat](https://github.com/tailscale/tailcat) server.

## What is TailSocks?

TailSocks creates a local SOCKS5 and/or an HTTP proxy server, automatically routing all traffic through a Tailscale exit node of your choice or a tailcat server. This gives you the flexibility to:

- **Route specific applications** through your Tailscale network without affecting your entire system
- **Use different exit nodes** for different applications simultaneously
- **Access your Tailnet resources** from applications that support SOCKS5 or HTTP proxies
- **Bypass VPN limitations** in applications that don't support traditional VPNs
- **Skip the tailnet entirely** by connecting to a tailcat server instead, with no Tailscale account required

## Use Cases

- **Selective routing**: Route only specific applications (browsers, CLI tools, etc) through your Tailscale network
- **Testing**: Test how your services behave from different network locations
- **Development**: Access development resources on your Tailnet without configuring your entire system
- **Privacy**: Route sensitive traffic through your home or office network
- **Multiple exit nodes**: Run multiple instances with different exit nodes for different purposes

## Start here

- [Quickstart](/docs/quickstart)
- [Proxies and Port Forwarding](/docs/proxies-and-forwarding)
- [Authentication](/docs/authentication)
- [Configuring Applications](/docs/configuring-applications)
- [Running in the Background](/docs/running-in-background)
- [tailcat Mode](/docs/tailcat)
- [Command-Line Options](/docs/cli-options)
- [Troubleshooting](/docs/troubleshooting)
