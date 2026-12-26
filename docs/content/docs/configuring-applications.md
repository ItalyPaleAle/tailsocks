---
title: "Configuring Applications"
weight: 40
---

Point individual browsers, CLI tools, or development workflows at TailSocks without changing your system-wide VPN or network configuration.

## Web Browsers

### Firefox

1. Settings → Network Settings → Configure how Firefox connects to the internet
2. Select "Manual proxy configuration"
3. SOCKS Host: `127.0.0.1`, Port: `5040`
4. Select "SOCKS v5"

To use the HTTP proxy instead, fill in "HTTP Proxy" with `127.0.0.1` and port `5041`, then select "Also use this proxy for HTTPS".

### Chrome/Chromium

```sh
chrome --proxy-server="socks5://127.0.0.1:5040"

# Or, using the HTTP proxy
chrome --proxy-server="http://127.0.0.1:5041"
```

## Command-Line Tools

Many CLI tools support SOCKS5 proxies via environment variables:

```sh
# Will use your exit node's IP
curl https://api.ipify.org --proxy socks5://127.0.0.1:5040
```

Tools that only understand HTTP proxies can use the `http_proxy` and `https_proxy` environment variables, which many CLIs honor without any per-tool configuration:

```sh
export http_proxy=http://127.0.0.1:5041
export https_proxy=http://127.0.0.1:5041
export no_proxy=localhost,127.0.0.1
```

### Git

```sh
git config --global http.proxy socks5://127.0.0.1:5040

# Or, using the HTTP proxy
git config --global http.proxy http://127.0.0.1:5041
```

### SSH

```sh
ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:5040 %h %p" user@host

# Or, using the HTTP proxy
ssh -o ProxyCommand="nc -X connect -x 127.0.0.1:5041 %h %p" user@host
```

## Examples

### Route Firefox through your home network

```sh
# Start TailSocks with your home exit node
tailsocks --exit-node home-server

# Configure Firefox to use SOCKS5 proxy at 127.0.0.1:5040
# Now browse with your home IP address
```

### Access internal development resources

```sh
# Start TailSocks with your exit node
tailsocks --exit-node office-node

# Use curl with the proxy
curl http://internal-service.tailnet --proxy socks5h://127.0.0.1:5040
```

### Run multiple instances for different exit nodes

```sh
# Terminal 1: Route through home
tailsocks --exit-node home --socks-addr 127.0.0.1:5040 --state-dir ./state-home

# Terminal 2: Route through office
tailsocks --exit-node office --socks-addr 127.0.0.1:5041 --state-dir ./state-office

# Now configure different apps to use different proxies
```
