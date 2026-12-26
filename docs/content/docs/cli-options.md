---
title: "Command-Line Options"
weight: 70
---

```text
Usage of tailsocks:
      --auth-password string          Password required to use the SOCKS5 and HTTP proxies, under the fixed username 'tailsocks'. Accepts the password itself, '-' to read it from stdin, or '@path/to/file' to read it from a file. Leave unset to allow unauthenticated access.
  -k, --authkey string                Optional Tailscale auth key (or set TS_AUTHKEY env var; if omitted, loads from disk or prompts)
  -e, --ephemeral                     Make this node ephemeral (auto-cleanup on disconnect)
  -x, --exit-node string              Exit node selector: IP or MagicDNS base name (e.g. 'home-exit'). Required unless --experimental-tailcat is set.
  -l, --exit-node-allow-lan-access    Allow access to local LAN while using exit node
      --experimental-tailcat string   Experimental. Connect through a tailcat server instead of joining a tailnet. Accepts a token, a DNS name whose "tailcat=" TXT record holds one, '@path/to/file', or '-' to read the TAILSOCKS_TAILCAT_TOKEN environment variable.
  -h, --help                          Show this help message
  -n, --hostname string               Tailscale node name (hostname) (default "tailsocks")
  -p, --http-addr string              HTTP proxy listen address (e.g. '127.0.0.1:5041'). Disabled when empty.
      --local-dns                     Use local DNS resolver instead of resolving DNS through the tunnel
      --log-file string               Write logs to this file, as JSON, instead of stderr. A file name on its own, such as 'tailsocks.log', is created inside --state-dir. When the file reaches 10 MB it is renamed to '<file>.old' (replacing any earlier one).
  -c, --login-server string           Optional control server URL (e.g. https://controlplane.tld for Headscale)
  -o, --oauth2                        Use OAuth2 credentials for authentication. When set, node is ephemeral by default.
  -a, --socks-addr string             SOCKS5 listen address. Set to an empty value to disable the SOCKS5 proxy. (default "127.0.0.1:5040")
  -s, --state-dir string              Directory to store tsnet state, or the tailcat client identity in tailcat mode (default "./tsnet-state")
      --tailcat-derpmap-url string    URL of the DERP map used to reach the tailcat server. Defaults to tailcat's own.
      --tailcat-dns string            DNS server to query through the tailcat tunnel, as 'ip:port', so names resolve on the exit node's side. Ignored when --local-dns is set. (default "1.1.1.1:53")
      --tailcat-key string            Path to the tailcat client identity, which the server allowlists with --allow. Defaults to 'tailcat-key.json' inside --state-dir, created on first run. Use 'new' for a throwaway key.
  -t, --tcp strings                   Forward a local TCP port to a remote host through the exit node, in the form 'LISTEN=TARGET' (e.g. '127.0.0.1:3900=test.com:3900'). Can be repeated to forward multiple ports.
      --verbose                       Include the verbose lines of the Tailscale logs
  -v, --version                       Show version
```

On Windows, the `install-service` and `uninstall-service` subcommands set TailSocks up as a service, and remove it: see [Running in the Background](/docs/running-in-background#windows). `install-service` takes the options above too.
