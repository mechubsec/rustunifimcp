<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustunifimcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustunifimcp/releases"><img alt="rustunifimcp version" src="https://img.shields.io/github/v/release/mechubsec/rustunifimcp?label=rustunifimcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustunifimcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustunifimcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for UniFi Network controllers. It lets an AI agent read sites, devices, clients and configuration, run a few operational actions and plan configuration changes as approved change sets, limited by token scopes and written to an audit log. It is **beta**: use it in a lab, not on production gear.

## How to install

### Manual

This runs the released container image over stdio for one user. You need Docker, [cosign](https://github.com/sigstore/cosign), a controller running UniFi Network 10.5.67 or UniFi OS Server 5.1.37 or newer (the server does not refuse an older one) and an API key for it.

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/rustunifimcp/\.github/workflows/release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-ref refs/tags/v0.11.0 \
  ghcr.io/mechubsec/rustunifimcp:0.11.0

mkdir -p unifimcp/etc unifimcp/state && cd unifimcp
curl -fsSL -o etc/controllers.json https://raw.githubusercontent.com/mechubsec/rustunifimcp/v0.11.0/packaging/examples/controllers.example.json
touch etc/api.key
chmod 0600 etc/controllers.json etc/api.key
```

Edit `etc/controllers.json` and set `endpoint` and `site`; leave `api_key_file` as it is, because it is the path inside the container. Put the API key in `etc/api.key` with an editor. If the controller's certificate is self-signed, save its CA certificate in `etc/` and add `"ca_pem_path": "/etc/unifimcp/<file>"`; there is no option to skip TLS checks.

Then register the server with your MCP client, from the same folder. For Claude Code:

```bash
claude mcp add unifi -- docker run --rm -i --user "$(id -u):$(id -g)" \
  -v "$PWD/etc:/etc/unifimcp:ro" -v "$PWD/state:/var/lib/unifimcp" \
  ghcr.io/mechubsec/rustunifimcp:0.11.0 --transport stdio
```

To run it as a network service with bearer tokens, follow the [Docker](docs/HOW-TO-SETUP-DOCKER.md) or [Debian 13 LXC](docs/HOW-TO-SETUP-LXC.md) guide.

### With an AI agent

Paste this into your AI coding agent:

```text
Install rustunifimcp 0.11.0 from https://github.com/mechubsec/rustunifimcp for use over stdio.
It is beta software: use it only with a lab UniFi controller.
It needs Docker, cosign, and a controller on UniFi Network 10.5.67 or UniFi OS Server 5.1.37
or newer. Tell me before you install anything, and ask me for the controller version.
Follow "How to install, Manual" in the README, with the same commands: verify the image with
cosign, create unifimcp/etc and unifimcp/state, and register the "docker run" command with my
MCP client. Stop if a check fails.
Ask me for the controller's address and site. I will write the API key into etc/api.key myself.
Never ask me to paste an API key, password or token, and never disable TLS checks.
Show me the commands, and ask before the server connects to my controller.
To prove it works, call unifimcp_status, then unifi_list_sites. Don't run any action or
change set unless I approve it. For an HTTP service instead, follow guides/agent-install.md.
```

## How to use

Ask your agent about your network: it uses `unifi_list_controllers`, `unifi_list_sites`, `unifi_list_resources`, `unifi_get_resource`, `unifi_search`, `unifi_query_stats` and the report tools.

Configuration changes go through `unifi_create_change_set`, `unifi_stage_change`, `unifi_diff_change_set`, `unifi_validate_change_set`, `unifi_approve_change_set` and `unifi_apply_change_set`. UniFi has no candidate configuration or commit, so applying writes to the live controller. Approval needs a second token marked as a human, which stdio cannot provide; use the HTTP setup for it.

On an HTTP install, mint a token (the secret is printed once). `--tools '*'` gives the read tools only:

```bash
sudo runuser -u unifimcp -- rustunifimcp token add \
  --tokens-file /var/lib/unifimcp/tokens.json \
  --name my-client --devices home --tools '*'
```

| Flag | What it does |
|------|--------------|
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `--controllers-file <file>` | The controller list. Default `/etc/unifimcp/controllers.json` |
| `-H`, `--host` and `-p`, `--port` | Where to listen. Default `127.0.0.1` and `30030`; the image and service unit use `30033` |
| `--tokens-file <file>` | Bearer tokens for HTTP |
| `--state-file <file>` | Keeps change sets across restarts |
| `--tls-cert` and `--tls-key` | Serve over HTTPS |
| `--allowed-host` and `--allowed-origin` | Host names and browser origins to accept |
| `--lab-mode` | Turns two-person approval off. For a single-operator lab |
| `--allow-direct-commit` | Permits device restart, adopt, upgrade and port power-cycle, and client block, unblock and reconnect, which act at once without approval |

The [reference](docs/reference.md) covers the tools, change control, private UniFi APIs, limits and the other documents.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Ubiquiti. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
