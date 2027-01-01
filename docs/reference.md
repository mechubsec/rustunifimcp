# rustunifimcp reference

Detail behind the [README](../README.md). rustunifimcp is beta; the statuses of all mechub servers are in the [server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

Authentication, transport, audit, policy, inventory and change control come from the shared [`mecmcp`](https://github.com/mechubsec/mecmcp) crates. This repository adds the UniFi resource model, tools and workflows.

## Controller version

The minimum is UniFi Network Application 10.5.67 or UniFi OS Server 5.1.37, which include the 2026 security fixes this project depends on (SAB-062, SAB-064, SAB-066/067). The server reports the version but does not refuse an older one; older controllers may lack endpoints or behave differently.

## Tools

There are 23 tools.

| Group | Tools |
|---|---|
| Read | `unifi_list_resources`, `unifi_get_resource`, `unifi_query_stats`, `unifi_search`, `unifi_list_sites` |
| Reports | `unifi_site_health_report`, `unifi_client_troubleshoot`, `unifi_topology_report`, `unifi_traffic_flow_report` |
| Actions | `unifi_device_action`, `unifi_client_action`, `unifi_backup_action` |
| Change control | `unifi_create_change_set`, `unifi_stage_change`, `unifi_get_change_set`, `unifi_diff_change_set`, `unifi_validate_change_set`, `unifi_approve_change_set`, `unifi_apply_change_set`, `unifi_cancel_change_set` |
| Admin | `unifi_list_controllers`, `unifimcp_status`, `unifi_add_controller` (always returns an error: edit `controllers.json` instead) |

- `kind` for `unifi_list_resources` and `unifi_get_resource`: `station`, `device`, `network`, `wlan`, `port_profile`, `dhcp_reservation`, `firewall_policy`, `firewall_zone`, `firewall_group`, `firewall_rule`, `port_forward`, `static_route`, `traffic_route`, `radius_profile`. Secrets are masked or left out before a result reaches the model (`rustunifimcp-core/src/redact.rs`).
- `firewall_rule` (the legacy ruleset) is read-only. `port_forward` and `static_route` can be created, updated and deleted with `unifi_stage_change`.
- `subject` for `unifi_query_stats`: `site`, `device`, `station`, `wlan`, `flow`, `event`, with a time window.
- `unifi_backup_action` offers `list` (at most 100 entries, with a `truncated` marker) and `trigger`. It does not download or validate backups, and it refuses `restore`.

## Actions and direct commits

`unifi_device_action` (`restart`, `adopt`, `upgrade`, `port_action`) and `unifi_client_action` (`block`, `unblock`, `reconnect`) act on the controller at once, with no change set. They are refused unless the server runs with `--allow-direct-commit`. `port_action` is a PoE power-cycle only. `locate` and a backup `trigger` are not gated.

## Change control

UniFi has no candidate configuration and no commit. The server captures the current state before a change, validates locally, applies the steps one at a time and rolls back as far as it can. This is not commit-confirmed.

Only a token minted with `--actor-type human` can approve; agent tokens and stdio callers are refused. `actor_type` is what the person minting the token claims, so a `human` token handed to an agent defeats the check. A change set expires 300 seconds after staging (`--approval-timeout-secs`). With `--lab-mode`, staging approves it as a recorded waiver.

## Site grants

`token add --sites` (and `token set-scope --sites`) limits the sites a token may write to. `unifi_device_action`, `unifi_client_action` and `unifi_backup_action` check the site named in the call. A change set always writes to the controller's `site` from `controllers.json`, so `unifi_stage_change` and `unifi_apply_change_set` check that one. A token without `--sites` is not limited, and reads are not limited by site.

## Write rules

`--sites` says where a token may write. `--write` says what it may do there, as `subject:action:object` rules:

```
rustunifimcp token add ... --tools unifi_device_action --sites default \
  --write device:restart:00:00:5e:00:53:01
```

| Subject | Actions | Object |
|---|---|---|
| `device` | `restart`, `locate`, `adopt`, `upgrade`, `port_action` | MAC |
| `client` | `block`, `unblock`, `reconnect` | MAC |
| `backup` | `trigger`, `restore` | `*` for `trigger`; backup id for `restore` |
| a writable resource kind, such as `network`, `wlan` or `firewall_group` | `create`, `update`, `delete` | id; `create` takes only `*` |
| `firewall_policy` | `reorder` | `<source_zone_id>/<destination_zone_id>` |

The object is always written out, and `*` means any. MACs match without case; ids match exactly. A backup `restore` rule is accepted, but applying a restore is not implemented.

- A rule grants no tool. The tool, controller and site scopes must allow the call as well.
- A token without rules is not limited by action or object. The server names such tokens that hold a write tool in a warning at startup.
- `--write` is repeatable or comma-separated. Without `--sites` it stores `--sites '*'`.
- `token set-scope --write` replaces the whole rule list and keeps the sites; `--sites` keeps the rules. `--write-unrestricted` removes the rules. All of these need `--yes`. Add `--server-pid` or send SIGHUP so the server reloads.
- `unifi_stage_change` checks the whole plan, and `unifi_apply_change_set` checks it again against the applying token. One uncovered change refuses the plan and nothing is written. `backup` `list`, and approving a change set, need no rule. A token with rules cannot call `unifi_add_controller`.
- A rollback after a failed apply needs no further rules.

Rules bound the call, not its effect. Editing a firewall group changes every policy that uses it, changing a network's zone or a zone's networks changes which policies apply, and `port_action` on a switch can cut power to a device the token does not name. An `update` rule allows every writable field. Reads, stdio callers and `--allow-no-auth` are not limited by rules.

### Before you downgrade

Releases up to 0.10.1 reject the **whole** token file if any token has write rules: the server does not start, and `token` commands, including `revoke`, fail. A running older server that is sent SIGHUP keeps its previous tokens, so a revocation in that file does not take effect.

Before you install an older binary, do one of these with the **new** one:

1. Revoke each limited token: `rustunifimcp token revoke --tokens-file <file> --name <name>`.
2. Remove its rules: `rustunifimcp token set-scope --tokens-file <file> --name <name> --write-unrestricted --yes`. This widens the token.

Or restore a copy of `tokens.json` taken before the upgrade. That also brings back any token revoked since, so revoke those again.

## Private UniFi APIs

The supported Integration API is much narrower than what a controller can do, so the server also uses the private `/api/s/` and `/v2/api/` routes. Each controller must opt in with `allow_private_api` in `controllers.json`; this is not a token scope.

## HTTP service

Request rates, concurrent requests, sessions and body size are limited by default, and each limit is a flag (`rustunifimcp --help`). `/healthz` and `/readyz` need no token; `/readyz` checks no dependencies. `/metrics` is off unless you pass `--enable-metrics`, and then answers loopback callers only.

## Container image

The image is `ghcr.io/mechubsec/rustunifimcp`, also published as `docker.io/mechub/rustunifimcp`, and the MCP registry entry `io.github.mechubsec/rustunifimcp` runs it over stdio. It runs as UID/GID 65532. Instead of passing `--user` as the README does, you can give that user the files: `sudo chown -R 65532:65532 etc state`.

## Parity with the previous server

[PARITY-AUDIT.md](PARITY-AUDIT.md) records how the tools compare with the third-party Python server this replaced: of 33 legacy tools in the usage window, 31 are covered and verified against a live controller, one (the port power-cycle) is built but not exercised live, and one (`set_device_port_overrides`) is a gap. See also [Migrating from unifi-mcp](MIGRATING-FROM-UNIFI-MCP.md).

## Other documents

| Document | What it is |
|---|---|
| [HOW-TO-SETUP-DOCKER.md](HOW-TO-SETUP-DOCKER.md) | Docker, two-person and lab mode |
| [HOW-TO-SETUP-LXC.md](HOW-TO-SETUP-LXC.md) | Proxmox LXC from scratch |
| [Controller certificates](runbooks/controller-certificate.md) | Runbook for the controller's TLS certificate |
| [Agent install guide](../guides/agent-install.md) | Verified, user-approved install steps for an AI agent |
| [PLAN.md](../PLAN.md) | Phase sequence and cutovers |
| [Cutover design](superpowers/specs/2026-08-26-rustunifimcp-cutover-design.md) | Deployment, controller trust and risks |
| [Original design](superpowers/specs/2026-07-24-rustunifimcp-design.md) | Tool surface, API tagging and change control |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Building and testing |
