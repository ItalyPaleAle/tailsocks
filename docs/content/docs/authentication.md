---
title: "Authentication"
weight: 30
---

TailSocks joins your Tailnet as its own node. You can authenticate interactively, with an auth key, or with OAuth2 client credentials.

## Auth key or interactive login

TailSocks will use your existing Tailscale authentication. If you're not logged in, you can provide an auth key:

```sh
# Via flag
tailsocks --exit-node home-server --authkey tskey-auth-xxxxx

# Via environment variable
export TS_AUTHKEY=tskey-auth-xxxxx
tailsocks --exit-node home-server
```

If there's no existing authentication state, you will see a URL to authenticate your node in the logs.

## Authentication with OAuth2 client credentials

Alternatively to using auth keys, you can provide [OAuth2 client credentials](https://tailscale.com/kb/1215/oauth-clients) for the Tailscale control plane. These are long-lived credentials that can be used repeatedly to register multiple nodes, and each node does not require manual approval (however, if Tailnet Lock is enabled, you will need to sign each created node manually).

1. Create a new OAuth2 client:
   1. Open the [**Trust credentials**](https://login.tailscale.com/admin/settings/trust-credentials) page of the Tailscale admin console. Select the Credential button, then choose OAuth.
   2. In the list of scopes, select only **Auth keys** with **write** access. This requires the name of an ACL tag that must be used for the nodes created with the OAuth2 client.
   3. Copy both the client ID and secret.
2. Create a local file with the credentials stored in `~/.config/tailsocks/oauth2.json` (`%USERPROFILE%/.config/tailsocks/oauth2.json` on Windows) with the client ID, client secret, and name of the tag:

   ```json
   {
     "client_id": "...",
     "client_secret": "tskey-client-...",
     "tag": "tag-name"
   }
   ```

Run TailSocks with the `--oauth2` (or `-o`) option to use OAuth2 credentials:

```sh
tailsocks --exit-node home-server --oauth2
```

> **Note:** when using OAuth2 credentials, nodes are registered as ephemeral by default. To make them persistent, use `--ephemeral=false`:

```sh
tailsocks --exit-node home-server --oauth2 --ephemeral=false
```

## Custom Tailscale Control Server

If you're using Headscale or another custom control server:

```sh
tailsocks --exit-node home-server --login-server https://headscale.example.com
```
