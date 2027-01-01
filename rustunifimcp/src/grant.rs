//! Per-token site write authority.
//!
//! UniFi Network is multi-site: one controller manages many sites, and the
//! operational write tools (`unifi_device_action`, `unifi_client_action`,
//! `unifi_backup_action`) already accept a
//! caller-supplied `site`, defaulting to the controller's configured site
//! when omitted. `unifi_stage_change` and `unifi_apply_change_set` take no
//! `site`: they write to the controller's configured site, and are held to the
//! grant for that site. Before this grant existed there was no way to restrict a
//! token to a subset of a multi-site deployment's sites: any token holding
//! write-tool scope for a controller could write to any site on it.
//!
//! A token with no grant (`grant: None`) is unrestricted by site. That is
//! this crate's pre-MEC-508 behavior, and it is what every token minted
//! before this change carries, so existing tokens keep working unchanged. A
//! token that carries a [`UnifiGrant`] is restricted to exactly the sites
//! named in it.

use mecmcp_auth::{Grant, GrantError, ScopeSet};
use rustunifimcp_core::changeset::validate::writable_fields;
use rustunifimcp_core::model::ResourceKind;
use rustunifimcp_core::tools::ops::validate_mac;
use serde::{Deserialize, Serialize};

/// Per-token site write authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiGrant {
    /// Sites this token may write to. [`ScopeSet::Wildcard`] permits every
    /// site; an allowlist permits only the named sites.
    pub sites: ScopeSet,
    /// Records that the operator minted this token with `--allow-self-approval`
    /// (MEC-503). Informational only: it grants no authority and is never
    /// consulted at call time, so editing it into a token file only silences
    /// the startup warning about unrecorded combined scopes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub self_approval: bool,
    /// Narrower write limits as `subject:action:object` rules, such as
    /// `device:restart:00:00:5e:00:53:01`. An object of `*` means any.
    /// `None` means no limit beyond tool, controller and site scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Vec<String>>,
}

/// Which part of a write rule a call failed to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteDenied {
    /// No rule names this subject and action.
    Action,
    /// The action is allowed, but not on this object.
    Object,
}

impl WriteDenied {
    /// The value of the audit record's `limit` field.
    #[must_use]
    pub const fn limit(self) -> &'static str {
        match self {
            Self::Action => "action",
            Self::Object => "object",
        }
    }
}

impl UnifiGrant {
    /// Check one write against the token's rules.
    ///
    /// MAC objects compare without case; every other object compares exactly.
    ///
    /// # Errors
    /// Returns which limit was hit if the token has rules and none matches.
    pub fn check_write(
        &self,
        subject: &str,
        action: &str,
        object: &str,
    ) -> Result<(), WriteDenied> {
        let Some(rules) = &self.write else {
            return Ok(());
        };
        let mut denied = WriteDenied::Action;
        for rule in rules {
            let mut parts = rule.splitn(3, ':');
            if parts.next() != Some(subject) || parts.next() != Some(action) {
                continue;
            }
            let allowed = parts.next().is_some_and(|allowed| {
                allowed == "*"
                    || allowed == object
                    || (matches!(subject, "device" | "client")
                        && allowed.eq_ignore_ascii_case(object))
            });
            if allowed {
                return Ok(());
            }
            denied = WriteDenied::Object;
        }
        Err(denied)
    }
}

/// Whether `rule` is a well-formed `subject:action:object` write rule.
fn is_valid_write_rule(rule: &str) -> bool {
    let mut parts = rule.splitn(3, ':');
    let (Some(subject), Some(action), Some(object)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let any = object == "*";
    let is_id = |id: &str| {
        !id.is_empty() && !id.contains(|c: char| c == '*' || c == '/' || c.is_whitespace())
    };
    match (subject, action) {
        ("device", "restart" | "locate" | "adopt" | "upgrade" | "port_action")
        | ("client", "block" | "unblock" | "reconnect") => any || validate_mac(object).is_ok(),
        ("backup", "trigger") => any,
        ("backup", "restore") => any || is_id(object),
        _ => {
            let writable = serde_json::from_value::<ResourceKind>(subject.into())
                .ok()
                .filter(|kind| writable_fields(*kind).is_some());
            match (writable, action) {
                (Some(_), "create") => any,
                (Some(_), "update" | "delete") => any || is_id(object),
                (Some(ResourceKind::FirewallPolicy), "reorder") => {
                    any || object
                        .split_once('/')
                        .is_some_and(|(source, dest)| is_id(source) && is_id(dest))
                }
                _ => false,
            }
        }
    }
}

/// `skip_serializing_if` helper: keep tokens without the opt-in byte-identical
/// to what earlier releases wrote.
fn is_false(value: &bool) -> bool {
    !value
}

impl Grant for UnifiGrant {
    type Action = ();

    fn allows_action(&self, (): Self::Action) -> bool {
        // UniFi's grant distinguishes subjects (sites) only; it has no
        // vendor action taxonomy the way Mist's catalog does, so every
        // grant permits its one action.
        true
    }

    fn allows_subject(&self, subject: &str) -> bool {
        self.sites.allows(subject)
    }

    fn validate(&self) -> Result<(), GrantError> {
        self.sites
            .validate("sites")
            .map_err(|error| GrantError::Invalid(error.to_string()))?;
        let Some(rules) = &self.write else {
            return Ok(());
        };
        if rules.is_empty() {
            return Err(GrantError::Invalid("write must not be empty".to_owned()));
        }
        match rules.iter().find(|rule| !is_valid_write_rule(rule)) {
            Some(rule) => Err(GrantError::Invalid(format!("unknown write rule {rule:?}"))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_allows_any_site() {
        let grant = UnifiGrant {
            sites: ScopeSet::Wildcard,
            self_approval: false,
            write: None,
        };
        assert!(grant.allows_subject("site-a"));
        assert!(grant.allows_subject("site-b"));
    }

    #[test]
    fn allowlist_allows_only_named_sites() {
        let grant = UnifiGrant {
            sites: ScopeSet::Allowlist(vec!["site-a".to_owned()]),
            self_approval: false,
            write: None,
        };
        assert!(grant.allows_subject("site-a"));
        assert!(!grant.allows_subject("site-b"));
    }

    #[test]
    fn allowlist_permits_each_of_its_multiple_sites() {
        let grant = UnifiGrant {
            sites: ScopeSet::Allowlist(vec!["site-a".to_owned(), "site-b".to_owned()]),
            self_approval: false,
            write: None,
        };
        assert!(grant.allows_subject("site-a"));
        assert!(grant.allows_subject("site-b"));
        assert!(!grant.allows_subject("site-c"));
    }

    #[test]
    fn validate_rejects_a_malformed_scope() {
        let grant = UnifiGrant {
            sites: ScopeSet::Allowlist(vec!["dup".to_owned(), "dup".to_owned()]),
            self_approval: false,
            write: None,
        };
        assert!(grant.validate().is_err());
    }

    #[test]
    fn validate_accepts_wildcard() {
        let grant = UnifiGrant {
            sites: ScopeSet::Wildcard,
            self_approval: false,
            write: None,
        };
        assert!(grant.validate().is_ok());
    }

    #[test]
    fn a_grant_written_before_self_approval_loads_as_false() {
        let grant: UnifiGrant = serde_json::from_str(r#"{"sites":["*"]}"#).expect("valid");
        assert!(!grant.self_approval);
    }

    fn limited(rules: &[&str]) -> UnifiGrant {
        UnifiGrant {
            sites: ScopeSet::Wildcard,
            self_approval: false,
            write: Some(rules.iter().map(|rule| (*rule).to_owned()).collect()),
        }
    }

    #[test]
    fn validate_accepts_every_rule_in_the_vocabulary() {
        for rule in [
            "device:restart:00:00:5e:00:53:01",
            "device:locate:*",
            "device:adopt:AA:bb:CC:dd:EE:ff",
            "device:upgrade:*",
            "device:port_action:*",
            "client:block:*",
            "client:unblock:00:00:5e:00:53:01",
            "client:reconnect:*",
            "backup:trigger:*",
            "backup:restore:abc123",
            "firewall_group:create:*",
            "network:update:abc123",
            "wlan:delete:*",
            "firewall_policy:reorder:zone-a/zone-b",
            "firewall_policy:reorder:*",
        ] {
            assert!(limited(&[rule]).validate().is_ok(), "{rule}");
        }
    }

    #[test]
    fn validate_rejects_malformed_rules_and_an_empty_list() {
        assert!(limited(&[]).validate().is_err());
        for rule in [
            "device:restart",
            "device:restart:",
            "device:restart:not-a-mac",
            "device:reboot:*",
            "client:restart:*",
            "backup:trigger:abc",
            "backup:restore:",
            "device:create:*",
            "station:update:*",
            "printer:update:*",
            "network:create:abc",
            "network:update:",
            "network:update:ab*",
            "network:reorder:a/b",
            "firewall_policy:reorder:zone-a",
        ] {
            assert!(
                limited(&["client:block:*", rule]).validate().is_err(),
                "{rule}"
            );
        }
    }

    #[test]
    fn check_write_separates_action_and_object_limits() {
        let grant = limited(&["device:restart:00:00:5E:00:53:0a", "network:update:AbC"]);
        let check = |subject, action, object| grant.check_write(subject, action, object);
        assert_eq!(check("device", "restart", "00:00:5e:00:53:0A"), Ok(()));
        assert_eq!(
            check("device", "restart", "00:00:5e:00:53:02"),
            Err(WriteDenied::Object)
        );
        assert_eq!(
            check("device", "upgrade", "00:00:5e:00:53:0a"),
            Err(WriteDenied::Action)
        );
        assert_eq!(check("network", "update", "abc"), Err(WriteDenied::Object));
        assert_eq!(
            limited(&["client:block:*"]).check_write("backup", "restore", "id"),
            Err(WriteDenied::Action)
        );
    }

    #[test]
    fn write_rules_round_trip_and_an_older_grant_shape_rejects_them() {
        /// The grant as releases before write rules declare it.
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OlderGrant {
            #[serde(rename = "sites")]
            _sites: ScopeSet,
        }

        let json = r#"{"sites":["*"],"write":["client:block:*"]}"#;
        let grant: UnifiGrant = serde_json::from_str(json).expect("valid");
        assert_eq!(serde_json::to_string(&grant).expect("valid"), json);
        assert!(serde_json::from_str::<OlderGrant>(json).is_err());
    }

    #[test]
    fn false_is_not_serialized_and_true_round_trips() {
        let plain = UnifiGrant {
            sites: ScopeSet::Wildcard,
            self_approval: false,
            write: None,
        };
        assert_eq!(
            serde_json::to_string(&plain).expect("valid"),
            r#"{"sites":["*"]}"#
        );

        let opted_in = UnifiGrant {
            self_approval: true,
            ..plain
        };
        let json = serde_json::to_string(&opted_in).expect("valid");
        assert_eq!(json, r#"{"sites":["*"],"self_approval":true}"#);
        assert_eq!(
            serde_json::from_str::<UnifiGrant>(&json).expect("valid"),
            opted_in
        );
    }
}
