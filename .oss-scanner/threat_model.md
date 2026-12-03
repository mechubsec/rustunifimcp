# Threat model

## What this project does and where untrusted input enters
rustunifimcp is an MCP server for UniFi Network controllers. It holds a controller API key, exposes a curated set of read and write tools to MCP clients (usually LLM agents), and turns tool calls into REST calls against one or more controllers (the documented Integration API, plus the private `/api/s/` and `/v2/api/` surfaces only when a controller opts in with `allow_private_api`). Writes go through a change-set lifecycle: stage, validate, diff, approve, apply, verify, roll back. Auth, transport, audit and change-set mechanics come from the shared `mecmcp-*` crates, consumed at a pinned git tag. Treat those crates as in scope when the flaw is reachable through this server.

Untrusted or semi-trusted input:
- The MCP HTTP transport (streamable HTTP, optionally TLS terminated by the server): every request, header and body from any network peer, before authentication.
- Bearer tokens and their scopes (allowed tools, controllers and actor type). A token is only trusted for what its scope grants.
- Tool arguments from the (possibly prompt-injected) agent: resource kinds, resource ids, staged field values, change-set ids, pagination and filter parameters. These become controller API paths, query strings and request bodies, and become configuration changes on a live network.
- Controller responses: JSON from the controller (and anything a client or a rogue device put into names, descriptions or hostnames on it) is parsed, projected, diffed and returned to the model, so it can carry attacker-controlled text.
- Local files: the controller inventory file (endpoints, API key env var or file, CA PEM path), the token store, and the change-set state file.
- Command-line flags and environment, which are operator-controlled.

## Components that matter most / least
Most important:
- Authentication and token scoping: no tool call without a valid token, no use of a tool, controller or write capability outside the token's scope. A token with only read tools must never reach a write path. Two-person control: the token that stages a change set cannot approve it, and a token combining stage and approve is refused unless explicitly allowed.
- Change-set lifecycle and approval: apply only after approval bound to the exact reviewed preview digest; approvals expire; ids are validated; pre-image capture, local validation and rollback must not be skippable. The state file is read with a hardened reader and must not be a way to forge an approval.
- Request construction: resource kinds map to fixed API paths, and staged bodies are limited to per-kind writable-field allow-lists. Resource ids and arguments must not allow path traversal, query injection, or reaching an endpoint other than the one intended (including private API endpoints on a controller that did not enable them).
- Output redaction: per-kind field allow-lists (and a denylist scan for firewall policies) must stop WLAN passphrases, VPN secrets and WireGuard keys, RADIUS shared secrets and WAN credentials from reaching tool output, pre-images, diffs, errors, logs and the audit trail.
- TLS to controllers: certificate verification is mandatory, with no skip-verify option. A private CA is trusted only through the inventory's PEM path.
- Audit log: integrity and completeness of records, and no secrets in them.

Less important: read-only report and formatting helpers, metrics (opt-in), packaging scripts, container and release workflows, and docs. Test code and test fixtures are out of scope as a source of vulnerabilities.

## How to exercise it
- `cargo test --workspace --locked` runs unit and integration tests; the integration tests start the server in process, including a TLS listener with generated certificates, and use mock controllers.
- The binary is `rustunifimcp`; `rustunifimcp --help` and `rustunifimcp token --help` show the flags and token management. The server needs a controllers inventory file and a token store to serve requests.
- No real UniFi controller is available; tests use in-process mock controllers.

## How you rate severity
- Critical: authentication bypass; escaping a token's tool or controller scope; applying a change set without a valid approval, or approving with the staging principal in two-person mode; path or request injection that reaches an unintended controller endpoint or lets a caller write unlisted fields; any way to disable or bypass TLS verification to a controller; remote code execution or memory corruption.
- High: leaking credentials or secrets (API key, bearer tokens, WLAN passphrases, VPN or WireGuard secrets, RADIUS secrets) into tool output, logs, error messages or the audit trail, including a redaction or projection failure; tampering with, suppressing or forging audit records; forging or replaying change-set state across digests.
- Medium: denial of service (unbounded memory, CPU or disk use, hangs, crashes or panics reachable by a remote caller or a malformed controller response, state-file corruption that blocks startup).
- Low: issues that need an already fully privileged token, local filesystem or operator access, or are only reachable with the documented relaxed flags `--lab-mode`, `--allow-insecure-bind` or `--allow-self-approval`, unless they break a guarantee those flags are documented to keep (for example, `--lab-mode` must still record that the approval was waived).

## Anything to leave alone
- Behaviour that is the documented effect of `--lab-mode`, `--allow-insecure-bind` (plain HTTP) or `--allow-self-approval`, and `--allow-direct-commit`, when the operator has set them.
- A token that was granted a tool doing what that tool is meant to do, including a write token changing the network.
- A malicious or compromised controller affecting what its own responses say; only report that it can harm the server process or other controllers.
- Weaknesses in the UniFi controller itself, or in the private UniFi API's lack of documentation.
- Dev-dependencies, tests, examples, packaging and CI workflows, unless they ship in the release artifact.
