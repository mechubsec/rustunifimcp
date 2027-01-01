//! Proves per-token site scoping on the real, authenticated request path
//! (MEC-508).
//!
//! Before this grant existed, any token holding `unifi_device_action` scope
//! for a controller could write to any site on it -- the four operational
//! write tools already accepted a caller-supplied `site`, but nothing
//! restricted which site a given token could name. These tests drive the
//! real HTTP router, the same way `two_person_control_http.rs` proves
//! two-person control at the call site rather than only in a unit test of the
//! helper it calls.
//!
//! The controller endpoint is an address nothing listens on
//! (`https://127.0.0.1:1`), so a call that gets past the site check fails
//! fast on a connection error rather than reaching a real network. That
//! failure is exactly the signal these tests need: it proves authorization
//! passed and the call reached the controller-facing code, without needing a
//! real UniFi controller.

use mecmcp_auth::{KnownNames, ScopeSet, TokenStoreFile};
use mecmcp_transport::{LimitsConfig, serve_router, test_client::McpClient};
use rustunifimcp::grant::UnifiGrant;
use rustunifimcp::server::UnifiServer;
use rustunifimcp_core::inventory::ControllerRegistry;
use rustunifimcp_core::tools::{TOOL_NAMES, WRITE_TOOLS};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// One controller, `home`, at an address nothing listens on. Every test here
/// either gets refused before the controller is ever contacted (the denial
/// cases) or reaches a fast, deterministic connection failure (the allowed
/// cases) -- neither needs a real UniFi controller.
fn registry_with_unreachable_controller() -> Arc<ControllerRegistry> {
    registry_at(1)
}

/// [`registry_with_unreachable_controller`] on a chosen loopback port.
fn registry_at(port: u16) -> Arc<ControllerRegistry> {
    let mut key = tempfile::NamedTempFile::new().expect("create api key file");
    key.write_all(b"dummy-api-key\n").expect("write api key");
    key.flush().expect("flush api key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key.path(), std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
    }
    let key_path = key.into_temp_path().keep().expect("persist api key file");

    let mut controllers = tempfile::NamedTempFile::new().expect("create controllers file");
    let body = format!(
        r#"{{"version":1,"devices":{{"home":{{"endpoint":"https://127.0.0.1:{port}","site":"default","api_key_file":"{}","allow_private_api":true}}}}}}"#,
        key_path.display()
    );
    controllers
        .write_all(body.as_bytes())
        .expect("write controllers file");
    controllers.flush().expect("flush controllers file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(controllers.path(), std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
    }

    Arc::new(ControllerRegistry::load(controllers.path()).expect("load controllers"))
}

/// Mint a token with write-tool scope and an optional site grant, writing
/// straight to the token store file (not through the CLI, which is covered
/// elsewhere).
fn mint_token(path: &std::path::Path, name: &str, sites: Option<Vec<String>>) -> String {
    mint_token_for(path, name, sites, &["unifi_device_action"])
}

/// [`mint_token`] with a chosen tool scope.
fn mint_token_for(
    path: &std::path::Path,
    name: &str,
    sites: Option<Vec<String>>,
    tools: &[&str],
) -> String {
    let grant = sites.map(|sites| UnifiGrant {
        sites: ScopeSet::Allowlist(sites),
        self_approval: false,
        write: None,
    });
    mint_grant(path, name, grant, tools)
}

/// [`mint_token_for`] with the whole grant chosen.
fn mint_grant(
    path: &std::path::Path,
    name: &str,
    grant: Option<UnifiGrant>,
    tools: &[&str],
) -> String {
    let known = KnownNames {
        devices: None,
        tools: TOOL_NAMES,
    };
    let secret = TokenStoreFile::<UnifiGrant>::add_with_options(
        path,
        name,
        ScopeSet::Wildcard,
        ScopeSet::Allowlist(tools.iter().map(|tool| (*tool).to_owned()).collect()),
        None,
        grant,
        None,
        None,
        None,
        None,
        None,
        &known,
    )
    .expect("mint token");
    secret.expose_secret().to_owned()
}

async fn start_server(
    token_store: Arc<TokenStoreFile<UnifiGrant>>,
) -> (String, CancellationToken, tokio::task::JoinHandle<()>) {
    start_server_in(token_store, false).await
}

/// [`start_server`] with lab mode chosen, so a staged set can reach apply
/// without a second principal.
async fn start_server_in(
    token_store: Arc<TokenStoreFile<UnifiGrant>>,
    lab_mode: bool,
) -> (String, CancellationToken, tokio::task::JoinHandle<()>) {
    start_server_with(
        token_store,
        lab_mode,
        registry_with_unreachable_controller(),
    )
    .await
}

/// [`start_server_in`] with the controller inventory and direct commit chosen.
async fn start_server_with(
    token_store: Arc<TokenStoreFile<UnifiGrant>>,
    lab_mode: bool,
    registry: Arc<ControllerRegistry>,
) -> (String, CancellationToken, tokio::task::JoinHandle<()>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let coordinator = rustunifimcp::changeset_state::build_coordinator(
        None,
        Duration::from_secs(300),
        lab_mode,
        None,
        None,
    )
    .expect("coordinator");
    let handler = UnifiServer::new(
        registry,
        lab_mode,
        coordinator,
        None,
        mecmcp_audit::DirectCommitPolicy::new(true),
    )
    .expect("server");

    let shutdown = CancellationToken::new();
    let plan = rustunifimcp::http_transport::build_http_router(
        handler,
        Some(token_store),
        Vec::new(),
        Vec::new(),
        LimitsConfig::default(),
        false,
        false,
        shutdown.clone(),
    )
    .expect("build router");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let shutdown_for_task = shutdown.clone();
    let task = tokio::spawn(async move {
        serve_router(
            plan,
            format!("127.0.0.1:{port}").parse().expect("address"),
            None,
            Duration::from_millis(50),
        )
        .await
        .expect("serve_router");
        drop(shutdown_for_task);
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    (format!("http://127.0.0.1:{port}"), shutdown, task)
}

/// Call `unifi_device_action` against `site` and return the tool result.
fn call_device_action(base_url: String, bearer: String, site: &str) -> serde_json::Value {
    let site = site.to_owned();
    let session_id = {
        let base_url = base_url.clone();
        let bearer = bearer.clone();
        McpClient::new(base_url)
            .expect("client")
            .with_bearer(bearer)
            .initialize()
            .expect("initialize")
    };

    McpClient::new(base_url)
        .expect("client")
        .with_bearer(bearer)
        .tools_call(
            &session_id,
            "unifi_device_action",
            serde_json::json!({
                "controller": "home",
                "device": "aa:bb:cc:dd:ee:ff",
                "action": "restart",
                "site": site,
            }),
        )
        .expect("tools/call")
}

/// A token scoped to `site-a` must be refused -- not silently redirected to
/// `site-a` or to the controller's default site -- when the call targets
/// `site-b`.
#[tokio::test]
async fn a_token_scoped_to_one_site_is_refused_for_another_site() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let bearer = mint_token(
        &tokens_path,
        "site-a-writer",
        Some(vec!["site-a".to_owned()]),
    );
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));

    let (base_url, shutdown, task) = start_server(store).await;

    let result =
        tokio::task::spawn_blocking(move || call_device_action(base_url, bearer, "site-b"))
            .await
            .expect("blocking task");

    let text = result["content"][0]["text"].as_str().expect("text content");
    assert!(
        result["isError"].as_bool().unwrap_or(false),
        "a token scoped to site-a must be refused for site-b, got: {result}"
    );
    assert!(
        text.contains("not authorized to write to site") && text.contains("site-b"),
        "the refusal must name the out-of-scope site, got: {text}"
    );
    // mecmcp-server redacts every tool_error unconditionally (mecmcp v0.25.0,
    // MEC-1020), and mecmcp-redact's key denylist matches "token" as a
    // substring; a denylisted-key match blanks the rest of the line, not
    // just the value. `SiteNotInScope`'s message says "caller", not "token",
    // specifically so this non-secret identifier survives that pass.
    assert!(
        text.contains("site-a-writer"),
        "the refusal must name the token, got: {text}"
    );

    shutdown.cancel();
    task.abort();
}

/// A token scoped to more than one site must be authorized for each of its
/// scoped sites -- the check is a positive allowlist over all named sites,
/// not just the first.
#[tokio::test]
async fn a_token_scoped_to_multiple_sites_writes_to_each() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let bearer = mint_token(
        &tokens_path,
        "multi-site-writer",
        Some(vec!["site-a".to_owned(), "site-b".to_owned()]),
    );
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));

    let (base_url, shutdown, task) = start_server(store).await;

    for site in ["site-a", "site-b"] {
        let result = tokio::task::spawn_blocking({
            let base_url = base_url.clone();
            let bearer = bearer.clone();
            let site = site.to_owned();
            move || call_device_action(base_url, bearer, &site)
        })
        .await
        .expect("blocking task");

        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.contains("not authorized to write to site"),
            "a token scoped to {site} must not be refused for it, got: {text}"
        );
        assert!(
            !text.is_empty(),
            "the call must still get a real answer for {site}: {result}"
        );
    }

    shutdown.cancel();
    task.abort();
}

/// A token minted with no `--sites` grant is unrestricted by site -- the
/// pre-MEC-508 default, kept so every token issued before per-site scoping
/// existed keeps working unchanged.
#[tokio::test]
async fn a_token_with_no_site_grant_is_unrestricted_by_site() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let bearer = mint_token(&tokens_path, "legacy-writer", None);
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));

    let (base_url, shutdown, task) = start_server(store).await;

    let result = tokio::task::spawn_blocking(move || {
        call_device_action(base_url, bearer, "any-site-at-all")
    })
    .await
    .expect("blocking task");

    let text = result["content"][0]["text"].as_str().unwrap_or_default();
    assert!(
        !text.contains("not authorized to write to site"),
        "a grantless token must not be refused by site scope, got: {text}"
    );
    assert!(
        !text.is_empty(),
        "the call must still get a real answer: {result}"
    );

    shutdown.cancel();
    task.abort();
}

/// Call one tool and return its result text, with whether it was an error.
async fn call_tool(
    base_url: &str,
    bearer: &str,
    tool: &'static str,
    arguments: serde_json::Value,
) -> (bool, String) {
    let (base_url, bearer) = (base_url.to_owned(), bearer.to_owned());
    tokio::task::spawn_blocking(move || {
        let client = || {
            McpClient::new(base_url.clone())
                .expect("client")
                .with_bearer(bearer.clone())
        };
        let session_id = client().initialize().expect("initialize");
        let result = client()
            .tools_call(&session_id, tool, arguments)
            .expect("tools/call");
        (
            result["isError"].as_bool().unwrap_or(false),
            result["content"][0]["text"]
                .as_str()
                .expect("text content")
                .to_owned(),
        )
    })
    .await
    .expect("blocking task")
}

const CHANGE_SET_TOOLS: &[&str] = &[
    "unifi_create_change_set",
    "unifi_stage_change",
    "unifi_apply_change_set",
    "unifi_get_change_set",
];

/// A firewall-group create needs no pre-image, so it stages without ever
/// reaching the (unreachable) controller.
async fn create_and_stage(base_url: &str, bearer: &str) -> (String, bool, String) {
    let (failed, text) = call_tool(
        base_url,
        bearer,
        "unifi_create_change_set",
        serde_json::json!({"controller": "home", "description": "site scope"}),
    )
    .await;
    assert!(!failed, "create: {text}");
    let value = serde_json::from_str::<serde_json::Value>(&text).expect("json");
    let id = value["change_set_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no change_set_id in {text}"))
        .to_owned();
    let (failed, text) = call_tool(
        base_url,
        bearer,
        "unifi_stage_change",
        serde_json::json!({
            "controller": "home",
            "change_set_id": id,
            "mutations": [{
                "operation": "create",
                "kind": "firewall_group",
                "body": {"name": "g", "group_type": "address-group", "group_members": ["192.0.2.1"]},
            }],
        }),
    )
    .await;
    (id, failed, text)
}

/// Change sets write to the controller's configured site, `default`, so a
/// token whose grant does not name it cannot stage or apply one.
#[tokio::test]
async fn change_sets_are_held_to_the_site_grant_at_stage_and_apply() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let allowed = mint_token_for(
        &tokens_path,
        "default-writer",
        Some(vec!["default".to_owned()]),
        CHANGE_SET_TOOLS,
    );
    let refused = mint_token_for(
        &tokens_path,
        "site-a-writer",
        Some(vec!["site-a".to_owned()]),
        CHANGE_SET_TOOLS,
    );
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));
    let (base_url, shutdown, task) = start_server_in(store, true).await;

    let (_, failed, text) = create_and_stage(&base_url, &refused).await;
    assert!(
        failed && text.contains("not authorized to write to site") && text.contains("default"),
        "stage must be refused by the site grant, got: {text}"
    );

    let (id, failed, text) = create_and_stage(&base_url, &allowed).await;
    assert!(!failed, "a granted token must still stage: {text}");

    let arguments = serde_json::json!({"controller": "home", "change_set_id": id});
    let (failed, text) = call_tool(
        &base_url,
        &refused,
        "unifi_apply_change_set",
        arguments.clone(),
    )
    .await;
    assert!(
        failed && text.contains("not authorized to write to site"),
        "apply must be refused by the site grant, got: {text}"
    );

    let (_, text) = call_tool(
        &base_url,
        &allowed,
        "unifi_get_change_set",
        arguments.clone(),
    )
    .await;
    assert!(
        text.contains("approved"),
        "a refused apply must not spend the approval: {text}"
    );

    let (_, text) = call_tool(&base_url, &allowed, "unifi_apply_change_set", arguments).await;
    assert!(
        !text.contains("not authorized to write to site") && text.contains("\"state\""),
        "a granted token must still reach apply: {text}"
    );

    shutdown.cancel();
    task.abort();
}

#[test]
fn a_token_file_with_an_unknown_write_rule_does_not_load() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    mint_grant(
        &tokens_path,
        "typo",
        limited_grant(&["client:block:*"]),
        &["unifi_client_action"],
    );
    let text = std::fs::read_to_string(&tokens_path).expect("read");
    std::fs::write(
        &tokens_path,
        text.replace("client:block:*", "client:blok:*"),
    )
    .expect("write");
    assert!(TokenStoreFile::<UnifiGrant>::load(&tokens_path).is_err());
}

/// A controller stand-in that counts connections and answers none.
fn counting_controller() -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, connections)
}

fn limited_grant(rules: &[&str]) -> Option<UnifiGrant> {
    Some(UnifiGrant {
        sites: ScopeSet::Wildcard,
        self_approval: false,
        write: Some(rules.iter().map(|rule| (*rule).to_owned()).collect()),
    })
}

#[tokio::test]
async fn write_rules_limit_operational_tools_before_the_controller_is_reached() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let tools = &[
        "unifi_device_action",
        "unifi_client_action",
        "unifi_backup_action",
        "unifi_add_controller",
    ];
    let limited = mint_grant(
        &tokens_path,
        "ap-restarter",
        limited_grant(&["device:restart:00:00:5E:00:53:01"]),
        tools,
    );
    let grantless = mint_grant(&tokens_path, "legacy-writer", None, tools);
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));
    let (port, connections) = counting_controller();
    let (base_url, shutdown, task) = start_server_with(store, false, registry_at(port)).await;

    let device = |mac: &str, action: &str| serde_json::json!({"controller": "home", "device": mac, "action": action});
    let refusals = [
        (
            "unifi_device_action",
            device("00:00:5e:00:53:02", "restart"),
            "device:restart is not permitted on 00:00:5e:00:53:02",
        ),
        (
            "unifi_device_action",
            device("00:00:5e:00:53:01", "locate"),
            "no write rule for device:locate",
        ),
        (
            "unifi_client_action",
            serde_json::json!({"controller": "home", "client": "00:00:5e:00:53:01", "action": "block"}),
            "no write rule for client:block",
        ),
        (
            "unifi_backup_action",
            serde_json::json!({"controller": "home", "action": "trigger"}),
            "no write rule for backup:trigger",
        ),
        (
            "unifi_add_controller",
            serde_json::json!({}),
            "not available to a caller with write rules",
        ),
    ];
    for (tool, arguments, expected) in refusals {
        let (failed, text) = call_tool(&base_url, &limited, tool, arguments).await;
        assert!(
            failed && text.contains("ap-restarter") && text.contains(expected),
            "{tool}: {text}"
        );
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "a refusal reached the controller"
    );

    // Allowed by rule (MAC case differs), `list` needs none, and a token
    // without rules is not limited: each gets as far as the controller.
    for (bearer, tool, arguments) in [
        (
            &limited,
            "unifi_device_action",
            device("00:00:5e:00:53:01", "restart"),
        ),
        (
            &limited,
            "unifi_backup_action",
            serde_json::json!({"controller": "home", "action": "list"}),
        ),
        (
            &grantless,
            "unifi_device_action",
            device("00:00:5e:00:53:02", "locate"),
        ),
    ] {
        let before = connections.load(Ordering::SeqCst);
        let (_, text) = call_tool(&base_url, bearer, tool, arguments).await;
        assert!(!text.contains("is not allowed"), "{tool}: {text}");
        assert!(
            connections.load(Ordering::SeqCst) > before,
            "{tool}: {text}"
        );
    }

    shutdown.cancel();
    task.abort();
}

/// Open a draft and return its id.
async fn create_change_set(base_url: &str, bearer: &str) -> String {
    let (failed, text) = call_tool(
        base_url,
        bearer,
        "unifi_create_change_set",
        serde_json::json!({"controller": "home", "description": "write rules"}),
    )
    .await;
    assert!(!failed, "create: {text}");
    serde_json::from_str::<serde_json::Value>(&text).expect("json")["change_set_id"]
        .as_str()
        .expect("change_set_id")
        .to_owned()
}

fn group_create() -> serde_json::Value {
    serde_json::json!({
        "operation": "create",
        "kind": "firewall_group",
        "body": {"name": "g", "group_type": "address-group", "group_members": ["192.0.2.1"]},
    })
}

/// Staging refuses the whole plan on one uncovered mutation, before the
/// pre-image is read and before lab mode could approve it.
#[tokio::test]
async fn write_rules_are_checked_over_the_whole_plan_at_stage() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    // Wildcards on other subjects must not reach `backup:restore`.
    let limited = mint_grant(
        &tokens_path,
        "fg-sync",
        limited_grant(&[
            "firewall_group:create:*",
            "firewall_group:update:abc",
            "network:delete:*",
            "backup:trigger:*",
            "backup:restore:good",
            "firewall_policy:reorder:za/zb",
        ]),
        CHANGE_SET_TOOLS,
    );
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));
    let (port, connections) = counting_controller();
    let (base_url, shutdown, task) = start_server_with(store, true, registry_at(port)).await;
    let id = create_change_set(&base_url, &limited).await;

    let stage = |mutations: serde_json::Value| {
        let arguments = serde_json::json!({
            "controller": "home", "change_set_id": id, "mutations": mutations,
        });
        call_tool(&base_url, &limited, "unifi_stage_change", arguments)
    };
    let update = |id: &str| serde_json::json!({"operation": "update", "kind": "firewall_group", "id": id, "body": {"name": "g"}});
    let restore = |backup: &str| serde_json::json!({"operation": "restore", "backup_id": backup});
    let reorder = |source: &str, dest: &str| {
        serde_json::json!({
            "operation": "reorder", "kind": "firewall_policy",
            "source_zone_id": source, "destination_zone_id": dest, "order": ["p"],
        })
    };

    for (mutations, expected) in [
        (
            serde_json::json!([update("abc"), update("def")]),
            "mutation 1: caller 'fg-sync' is not allowed this object: \
             firewall_group:update is not permitted on def",
        ),
        (
            serde_json::json!([{"operation": "delete", "kind": "firewall_group", "id": "abc"}]),
            "no write rule for firewall_group:delete",
        ),
        (
            serde_json::json!([restore("other")]),
            "backup:restore is not permitted on other",
        ),
        (
            serde_json::json!([reorder("zb", "za")]),
            "firewall_policy:reorder is not permitted on zb/za",
        ),
    ] {
        let (failed, text) = stage(mutations).await;
        assert!(
            failed && text.contains(expected) && text.contains("nothing was written"),
            "{expected}: {text}"
        );
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "a refusal read the controller"
    );

    // A permitted reorder gets as far as the pre-image read.
    let (_, text) = stage(serde_json::json!([reorder("za", "zb")])).await;
    assert!(!text.contains("is not allowed"), "{text}");
    assert!(connections.load(Ordering::SeqCst) > 0, "{text}");

    // The refusals left the draft open, and a covered plan stages.
    let (failed, text) = stage(serde_json::json!([group_create(), restore("good")])).await;
    assert!(!failed, "{text}");

    shutdown.cancel();
    task.abort();
}

#[tokio::test]
async fn apply_checks_the_applying_token_without_spending_the_approval() {
    let tokens_dir = tempfile::tempdir().expect("tempdir");
    let tokens_path = tokens_dir.path().join("tokens.json");
    let narrow = mint_grant(
        &tokens_path,
        "narrower",
        limited_grant(&["firewall_group:update:*"]),
        CHANGE_SET_TOOLS,
    );
    let permitted = mint_grant(
        &tokens_path,
        "fg-sync",
        limited_grant(&["firewall_group:create:*"]),
        CHANGE_SET_TOOLS,
    );
    let store = Arc::new(TokenStoreFile::<UnifiGrant>::load(&tokens_path).expect("load store"));
    let (port, connections) = counting_controller();
    let (base_url, shutdown, task) = start_server_with(store, true, registry_at(port)).await;

    let (id, failed, text) = create_and_stage(&base_url, &permitted).await;
    assert!(!failed, "stage: {text}");
    let arguments = serde_json::json!({"controller": "home", "change_set_id": id});

    let (failed, text) = call_tool(
        &base_url,
        &narrow,
        "unifi_apply_change_set",
        arguments.clone(),
    )
    .await;
    assert!(
        failed
            && text.contains("apply refused: mutation 0")
            && text.contains("firewall_group:create"),
        "apply: {text}"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "a refusal reached the controller"
    );
    let (_, text) = call_tool(
        &base_url,
        &permitted,
        "unifi_get_change_set",
        arguments.clone(),
    )
    .await;
    assert!(text.contains("approved"), "the approval was spent: {text}");

    let (_, text) = call_tool(&base_url, &permitted, "unifi_apply_change_set", arguments).await;
    assert!(!text.contains("is not allowed"), "{text}");
    assert!(connections.load(Ordering::SeqCst) > 0, "{text}");

    shutdown.cancel();
    task.abort();
}

/// A new write tool must be put in one of these lists, so it cannot ship
/// without a decision about write rules.
#[test]
fn every_write_tool_is_classified_for_write_rules() {
    /// Refused unless a token's rules cover the call.
    const CHECKED: &[&str] = &[
        "unifi_add_controller",
        "unifi_device_action",
        "unifi_client_action",
        "unifi_backup_action",
        "unifi_stage_change",
        "unifi_apply_change_set",
    ];
    /// Writes nothing to the controller; approving is review (design D3).
    const EXEMPT: &[&str] = &[
        "unifi_create_change_set",
        "unifi_diff_change_set",
        "unifi_validate_change_set",
        "unifi_approve_change_set",
        "unifi_get_change_set",
        "unifi_cancel_change_set",
    ];
    let mut classified = [CHECKED, EXEMPT].concat();
    classified.sort_unstable();
    let mut registered = WRITE_TOOLS.to_vec();
    registered.sort_unstable();
    assert_eq!(classified, registered);
}
