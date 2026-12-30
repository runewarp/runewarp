//! Role facts reported in Managed state documents.
//!
//! Every `PUT .../state` body is the role's full current Managed state document: the session-owned
//! applied `revision`, then the role's facts in order. The session stays role-agnostic: a role
//! supplies a [`RoleState`] that renders its facts and signals when they may have changed.

use std::fmt;

use futures_util::future::BoxFuture;
use serde::ser::SerializeMap as _;
use serde::{Serialize, Serializer};
use serde_json::Value;

/// Maximum worst-case JSON-encoded size in bytes of the hosting Endpoint `"services"` inventory
/// object (`{"seq":18446744073709551615,"names":[...]}`).
pub const MAX_HOSTED_SERVICE_INVENTORY_BYTES: usize = 64 * 1024;

/// Role facts in wire order. Facts named `revision`, `completed_change_seq`, or `services` are
/// ignored: the session owns all three.
pub type StateFields = Vec<(&'static str, Value)>;

/// Source of the facts one Managed role reports after `revision` in every Managed state document.
pub trait RoleState: Send + Sync + 'static {
    /// Render the current facts. Called when a state request starts, so it sees the latest state.
    fn fields(&self) -> BoxFuture<'_, StateFields>;

    /// Resolve after a reported fact may have changed. Implementations must keep a change made
    /// while nobody waits, as `Notify::notify_one` does, so no change is lost between requests.
    fn changed(&self) -> BoxFuture<'_, ()>;

    /// Sorted opted-in managed Service names for hosting Endpoint sessions.
    fn hosted_services(&self) -> BoxFuture<'_, Option<Vec<String>>> {
        Box::pin(std::future::ready(None))
    }
}

/// Wire representation of the hosting Endpoint `"services"` inventory object (`seq` before `names`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct HostedServicesState<'a> {
    pub(crate) seq: u64,
    pub(crate) names: &'a [String],
}

/// Wire representation used to measure worst-case encoded size without cloning name strings.
#[derive(Serialize)]
struct HostedServicesMeasure<'a> {
    seq: u64,
    names: &'a [&'a str],
}

/// Error returned when the worst-case JSON-encoded `"services"` inventory exceeds
/// [`MAX_HOSTED_SERVICE_INVENTORY_BYTES`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedServiceInventoryLimitError {
    pub encoded_bytes: usize,
    pub max_bytes: usize,
}

impl fmt::Display for HostedServiceInventoryLimitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "managed service inventory encoded size ({} bytes) exceeds limit of {} bytes",
            self.encoded_bytes, self.max_bytes
        )
    }
}

impl std::error::Error for HostedServiceInventoryLimitError {}

/// Measure the exact worst-case JSON-encoded byte length of the `"services"` object for `names`,
/// using [`u64::MAX`] for `seq` so an accepted inventory can never exceed the cap as `seq` grows.
pub fn hosted_service_inventory_max_encoded_bytes<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> usize {
    let names: Vec<&'a str> = names.into_iter().collect();
    serde_json::to_vec(&HostedServicesMeasure {
        seq: u64::MAX,
        names: &names,
    })
    .expect("hosted service inventory always serializes")
    .len()
}

/// Validate that the worst-case JSON-encoded size of the `"services"` object for `names` fits
/// within [`MAX_HOSTED_SERVICE_INVENTORY_BYTES`]. Never truncates.
pub fn validate_hosted_service_inventory<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<usize, HostedServiceInventoryLimitError> {
    let encoded_bytes = hosted_service_inventory_max_encoded_bytes(names);
    if encoded_bytes > MAX_HOSTED_SERVICE_INVENTORY_BYTES {
        return Err(HostedServiceInventoryLimitError {
            encoded_bytes,
            max_bytes: MAX_HOSTED_SERVICE_INVENTORY_BYTES,
        });
    }
    Ok(encoded_bytes)
}

/// Managed state document body: `revision` first, then role facts in order, then optional
/// Relay-only `completed_change_seq`, then optional hosting-only `services`.
pub(super) struct ManagedStateDocument<'a> {
    pub(super) revision: &'a str,
    pub(super) fields: &'a [(&'static str, Value)],
    pub(super) completed_change_seq: Option<u64>,
    pub(super) services: Option<HostedServicesState<'a>>,
}

impl Serialize for ManagedStateDocument<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("revision", self.revision)?;
        for (name, value) in self.fields {
            if *name != "revision" && *name != "completed_change_seq" && *name != "services" {
                map.serialize_entry(name, value)?;
            }
        }
        if let Some(seq) = self.completed_change_seq {
            map.serialize_entry("completed_change_seq", &seq)?;
        }
        if let Some(services) = &self.services {
            map.serialize_entry("services", services)?;
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        HostedServiceInventoryLimitError, HostedServicesState, MAX_HOSTED_SERVICE_INVENTORY_BYTES,
        ManagedStateDocument, hosted_service_inventory_max_encoded_bytes,
        validate_hosted_service_inventory,
    };

    #[test]
    fn documents_put_the_revision_first_and_ignore_a_role_revision_and_services() {
        let fields = vec![
            ("generation", json!("g")),
            ("revision", json!("spoofed")),
            ("services", json!({"seq": 99, "names": ["spoofed"]})),
            ("tunnels", json!({"b": 1, "a": 2})),
        ];
        let body = serde_json::to_string(&ManagedStateDocument {
            revision: "srv-42",
            fields: &fields,
            completed_change_seq: None,
            services: None,
        })
        .unwrap();
        assert_eq!(
            body,
            r#"{"revision":"srv-42","generation":"g","tunnels":{"a":2,"b":1}}"#
        );
    }

    #[test]
    fn documents_emit_hosting_services_after_role_facts_with_seq_before_names() {
        let names = vec!["api".to_owned(), "web".to_owned()];
        let fields = vec![("relays", json!({}))];
        let body = serde_json::to_string(&ManagedStateDocument {
            revision: "ep-1",
            fields: &fields,
            completed_change_seq: None,
            services: Some(HostedServicesState {
                seq: 7,
                names: &names,
            }),
        })
        .unwrap();
        assert_eq!(
            body,
            r#"{"revision":"ep-1","relays":{},"services":{"seq":7,"names":["api","web"]}}"#
        );
    }

    #[test]
    fn documents_emit_completed_change_seq_after_role_facts_and_ignore_spoofed_role_field() {
        let fields = vec![
            ("generation", json!("g")),
            ("completed_change_seq", json!(999)),
            ("draining", json!(false)),
            ("tunnels", json!({})),
            ("visitors", json!(0)),
        ];
        let body = serde_json::to_string(&ManagedStateDocument {
            revision: "rly-42",
            fields: &fields,
            completed_change_seq: Some(42),
            services: None,
        })
        .unwrap();
        assert_eq!(
            body,
            r#"{"revision":"rly-42","generation":"g","draining":false,"tunnels":{},"visitors":0,"completed_change_seq":42}"#
        );

        let omitted = serde_json::to_string(&ManagedStateDocument {
            revision: "rly-42",
            fields: &fields,
            completed_change_seq: None,
            services: None,
        })
        .unwrap();
        assert_eq!(
            omitted,
            r#"{"revision":"rly-42","generation":"g","draining":false,"tunnels":{},"visitors":0}"#
        );
    }

    fn inventory_of_exact_bytes(target_bytes: usize) -> Vec<String> {
        let empty = hosted_service_inventory_max_encoded_bytes(std::iter::empty());
        assert_eq!(empty, r#"{"seq":18446744073709551615,"names":[]}"#.len());
        assert!(target_bytes > empty);
        let mut names = Vec::new();
        let mut index = 0usize;
        loop {
            let current =
                hosted_service_inventory_max_encoded_bytes(names.iter().map(String::as_str));
            let remaining = target_bytes - current;
            let overhead = if names.is_empty() { 2 } else { 3 }; // "" or ,""
            if remaining <= 63 + overhead {
                let len = remaining - overhead;
                let prefix = format!("z{index:04}-");
                assert!(len >= prefix.len(), "remaining {remaining} too small");
                names.push(format!("{prefix}{}", "a".repeat(len - prefix.len())));
                break;
            }
            let prefix = format!("s{index:04}-");
            names.push(format!("{prefix}{}", "a".repeat(63 - prefix.len())));
            index += 1;
        }
        assert_eq!(
            hosted_service_inventory_max_encoded_bytes(names.iter().map(String::as_str)),
            target_bytes
        );
        names
    }

    #[test]
    fn hosted_service_inventory_accepts_exact_64_kib_and_rejects_64_kib_plus_one() {
        let exact = inventory_of_exact_bytes(MAX_HOSTED_SERVICE_INVENTORY_BYTES);
        assert_eq!(
            validate_hosted_service_inventory(exact.iter().map(String::as_str)),
            Ok(MAX_HOSTED_SERVICE_INVENTORY_BYTES)
        );
        let serialized_at_max_seq = serde_json::to_vec(&HostedServicesState {
            seq: u64::MAX,
            names: &exact,
        })
        .unwrap();
        assert_eq!(
            serialized_at_max_seq.len(),
            MAX_HOSTED_SERVICE_INVENTORY_BYTES
        );

        let oversized = inventory_of_exact_bytes(MAX_HOSTED_SERVICE_INVENTORY_BYTES + 1);
        assert_eq!(
            validate_hosted_service_inventory(oversized.iter().map(String::as_str)),
            Err(HostedServiceInventoryLimitError {
                encoded_bytes: MAX_HOSTED_SERVICE_INVENTORY_BYTES + 1,
                max_bytes: MAX_HOSTED_SERVICE_INVENTORY_BYTES,
            })
        );
    }
}
