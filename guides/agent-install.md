# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustunifimcp from
https://github.com/mechubsec/rustunifimcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

rustunifimcp is **beta**: it is for a lab, not production gear. Say so to the
user up front.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against controllers the user names. Never approve or apply a change
  set, and never enable `--lab-mode` or `--allow-direct-commit` against a
  production controller.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustunifimcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `rustunifimcp_<version>_amd64.tar.gz` plus `.sha256` and `.cosign.bundle` (extracts to `rustunifimcp_<version>_amd64/`) |
| Image | `ghcr.io/mechubsec/rustunifimcp:<version>` (also `docker.io/mechub/rustunifimcp`; MCP registry name `io.github.mechubsec/rustunifimcp`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | this repository's own `.github/workflows/release-image.yml`, trigger `push`. The image is signed with `cosign sign` there, not by a mecmcp reusable workflow |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | HTTP on port 30033 (`/mcp`, plus unauthenticated `/healthz` and `/readyz`), or stdio |
| Service user and unit | `unifimcp`, `rustunifimcp.service` |
| Config and secrets | `/etc/unifimcp/controllers.json` (shape in `controllers.example.json`), the controller API key in the file `api_key_file` names (`/etc/unifimcp/api.key` in the example), bearer store `/var/lib/unifimcp/tokens.json`, `/var/lib/unifimcp/audit-hmac.key`, optional `/etc/unifimcp/secrets.env`. State directories are owned by UID 65532 in the image |
| Platform | Linux. The LXC install needs Debian 13 |
| Controller version | UniFi Network 10.5.67 or UniFi OS Server 5.1.37 at minimum. Refuse a controller below that |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustunifimcp --json tagName --jq .tagName)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustunifimcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir runifi-install && cd runifi-install
base="https://github.com/mechubsec/rustunifimcp/releases/download/$tag"
tarball="rustunifimcp_${version}_amd64.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustunifimcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker, resolve the image digest for that version, then verify the digest
and run it by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustunifimcp
digest=$(docker buildx imagetools inspect "$repo:$version" | awk '/^Digest:/{print $2}')
image="$repo@$digest"
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/rustunifimcp/\.github/workflows/release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustunifimcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected for the
  LXC install (verify against what you read; report any difference):
  - it must run as root on Debian 13, from inside the extracted directory
    (`sh packaging/lxc/install.sh`), and first checks that `BUILD-INFO`'s
    `binary_sha256` matches the shipped `rustunifimcp` binary;
  - system user and group `unifimcp` (shell `/usr/sbin/nologin`, home
    `/var/lib/unifimcp`), `/etc/unifimcp` (0750) and `/var/lib/unifimcp` (0700);
  - `/usr/local/bin/rustunifimcp`; `/etc/unifimcp/controllers.json` copied from
    the example (mode 0600, only if absent); an empty
    `/var/lib/unifimcp/tokens.json` and a generated
    `/var/lib/unifimcp/audit-hmac.key`, both 0600, only if absent;
  - `/etc/systemd/system/rustunifimcp.service`, rendered from a template: the
    installer substitutes the bind address, allowed hosts and allowed origins
    from the guest's hostname (`UNIFIMCP_HOSTNAME` overrides it) and first IP;
  - `apt-get install` of `curl` and `ca-certificates`;
  - it runs `systemctl daemon-reload`, and prints whether the unit's egress
    filter is enforced (it is normally not enforced in an unprivileged LXC);
  - no listening port of its own, and it does not enable or start the service.
- `packaging/systemd/rustunifimcp.service` from the tarball (a template; the
  installer fills in the `@...@` placeholders): the hardening flags, and that
  **the stock unit binds `0.0.0.0:30033` with TLS**
  (`/etc/unifimcp/tls/fullchain.pem` and `privkey.pem`) rather than loopback.
  Report this to the user: the service will not start until they provide those
  certificates or you write a drop-in (step 6). It does not pass `--lab-mode`
  or `--allow-direct-commit`.
- The [reference](../docs/reference.md) and the
  [LXC](../docs/HOW-TO-SETUP-LXC.md) and [Docker](../docs/HOW-TO-SETUP-DOCKER.md)
  how-tos. Summarize them.
- The token scope you intend to mint (see step 4).

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Docker stdio image* for one user (`--transport stdio`; the README "How to
     install" section, also the MCP registry entry): no bearer
     token and no listening port, so token scopes do not apply. stdio carries
     no caller identity, so change-set approval and direct commits are
     refused.
   - *HTTP service in a Debian 13 LXC* (the release tarball; see
     [`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md)).
   - *HTTP service in Docker* (see
     [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)).

   Recommend stdio, or HTTP with a read-only token when the user wants the
   server limited to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID. Check that port 30033 is free
   (`ss -ltn 'sport = :30033'`) and ask before reusing it. For HTTP, ask whether
   the user has TLS certificates for the stock unit or wants a loopback or
   lab-style drop-in.
3. **Which UniFi controllers to add** and where the API key comes from. The
   user writes `controllers.json` (per `controllers.example.json`: `endpoint`,
   `site`, `api_key_file`, `allow_private_api`) and the API key file
   themselves, creating the key in the controller. The key never goes in chat,
   in the JSON or on a command line.
4. **Controller version.** Ask for each controller's version and refuse one
   below UniFi Network 10.5.67 / UniFi OS Server 5.1.37.
5. **Access.** Start with a read-only token: `--tools '*'` resolves to the read
   tools only. Scope `--devices` to the controllers the user named rather than
   `'*'` unless they approve all of them. Name write tools explicitly only if
   the user asks. Never enable `--lab-mode` against production.

Safety defaults you must keep and state to the user:

- UniFi has no candidate or commit stage: an approved change set is applied to
  the live configuration immediately. Never approve or apply one as part of the
  install.
- Two-person control is the default: the token that stages a change cannot
  approve it, and the approving token needs `--actor-type human`. Do not pass
  `--lab-mode`, `--allow-direct-commit` or `--allow-self-approval`.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<api-key>`, `<token>`), and wait for the user's approval. File modes and
owners are checked after the files exist, at the end of step 6 and in step 7.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user and unit and leaves the service stopped:

```sh
pct push <vmid> "$tarball" /tmp/pkg.tar.gz
pct exec <vmid> -- bash -lc "rm -rf /tmp/unifimcp-pkg && mkdir /tmp/unifimcp-pkg && cd /tmp/unifimcp-pkg && tar xzf /tmp/pkg.tar.gz && cd rustunifimcp_${version}_amd64 && sh packaging/lxc/install.sh"
```

Then the user places `controllers.json` and the API key under `/etc/unifimcp`;
set owner `unifimcp` and mode `0600` on each, as in section 5 of
[`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md). With TLS certificates
in `/etc/unifimcp/tls/`, the stock unit is enough. Otherwise write a site
drop-in (`/etc/systemd/system/rustunifimcp.service.d/override.conf`) that
restates the installed unit's `ExecStart` in full, with an empty `ExecStart=`
first, changing only the bind, TLS and allowed-host flags. Take the flag names
from `rustunifimcp --help` and the installed unit. Plain HTTP needs
`--allow-insecure-bind` and at least one `--allowed-origin` for a non-loopback
bind. Never edit the shipped unit.

**Docker.** Follow [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)
with `$image` from step 2 (by digest) in place of the tag it shows, and put the
in-container path in `api_key_file`. Use one ownership scheme throughout: either
the how-to's `--user "$(id -u):$(id -g)"` with `etc` and `state` owned by the
host user, or `chown` them to UID 65532 and drop `--user`. Do not mix them.

**Stdio.** Use the README "How to install" `docker run` command with `$image`
in place of its tagged image, with `controllers.json` and the key in `etc/` and a writable
`state/` (files `0600`). That command passes `--user`, so the host user must own
`etc/` and `state/`; do not `chown` them to 65532. Register the same `docker run --rm -i`
command in the client.

**Mint the read-only token (HTTP).** Run `token add` as the service user so
`tokens.json` keeps its owner. Redirect stdout to a `0600` file (`umask 077`) so
the secret never enters your context, do not read that file, and tell the user
its path. The user copies the secret into their client's secret store or an
environment variable.

```sh
(umask 077; pct exec <vmid> -- runuser -u unifimcp -- /usr/local/bin/rustunifimcp token add \
  --tokens-file /var/lib/unifimcp/tokens.json \
  --name my-client --devices <approved-controllers> --tools '*' > ./my-client.token)
```

Check the rendered unit and file modes now that they exist:
`systemctl cat rustunifimcp.service | grep -c '@[A-Z_]*@'` must print `0`, and
`stat -c '%a %U %n'` on `controllers.json`, the API key file and `tokens.json`
must show `600` and owner `unifimcp` (LXC) or the Docker owner you chose. If
not, stop.

Start the service, and signal it after any later token change:

```sh
pct exec <vmid> -- systemctl daemon-reload
pct exec <vmid> -- systemctl enable --now rustunifimcp.service   # first start
pct exec <vmid> -- systemctl kill -s HUP rustunifimcp.service    # after a later token change
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `UNIFI_MCP_TOKEN`; you never write its value). Use the
scheme and host the server actually serves (`https` with the stock unit):

- Claude Code: `.mcp.json` or `claude mcp add`, with `"type": "http"`,
  `"url": "https://<host>:30033/mcp"` and
  `"headers": {"Authorization": "Bearer ${UNIFI_MCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.unifi]`, with
  `url = "https://<host>:30033/mcp"` and `bearer_token_env_var = "UNIFI_MCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.

Restart or reload the client. Never use `--allow-no-auth`.

## 7. Verify and report

- Call the `unifimcp_status` tool. Then call `unifi_list_controllers` and one
  read-only tool such as `unifi_list_sites` against **one** controller the user
  named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  <scheme>://<host>:30033/mcp -H 'content-type: application/json' -d '{}'`
  (`-k` is not allowed: use the server's real certificate, or run it where the
  plain-HTTP listener is). It should print `401` (up, rejecting unauthenticated
  callers). `000` means nothing is listening and `421` means the allowed-host
  list is wrong. `/healthz` and `/readyz` need no token.
- Check `rustunifimcp --version` matches the release.
- Re-check that `controllers.json`, the API key file and `tokens.json` are
  still mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rustunifimcp token list ...` shows names and scopes,
  never secrets), the safety mode, and how to uninstall: stop and disable
  `rustunifimcp`, remove `/usr/local/bin/rustunifimcp`, the unit and any
  drop-in, `/etc/unifimcp` and `/var/lib/unifimcp`, and the `unifimcp` user
  (LXC); remove the container and its state directory (Docker or stdio); and
  delete the client config entry.

Verify only with the controller and API key the user authorized for this
install, keep them out of chat, and run read-only calls only. Never use real
customer data or other credentials.
