//! Role-specific Managed-session snapshot input validation.
//!
//! Protocol JSON uses snake_case plural fields only. Validation reuses the same
//! Public-hostname, Endpoint-identity, and Relay-address normalization rules as
//! static configuration, while permitting an empty overall collection.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Deserializer};

use super::limits::{ManagedSessionLimitKind, ManagedSessionLimits};

use crate::config::RelayTunnelConfig;
use crate::hostname::PublicHostnameMap;
use crate::relay::authorization::PeerPolicy;
use crate::tunnel::RelayRuntimeGeneration;
use crate::{
    EndpointIdentity, ParseEndpointIdentityError, PublicHostnamePattern, RelayAddress, TunnelId,
    endpoint::peer::valid_alias,
};

/// Validated Relay role input from a Managed-session snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayManagedInput {
    /// Each Tunnel with its `allow_peers`. A Tunnel may admit Visitors, peers or both.
    pub tunnels: Vec<(RelayTunnelConfig, PeerPolicy)>,
    /// Replacement hint to advertise on Tunnel event streams; `None` clears it.
    pub replacement_generation: Option<RelayRuntimeGeneration>,
    /// Start the one-way drain. `false` or absent leaves the Relay as it is.
    pub drain: bool,
    /// Optional Control-assigned monotonic positive change sequence (`>= 1`) for ordered
    /// withdrawal completion evidence.
    pub change_seq: Option<u64>,
}

mod routing;
pub use routing::{CertificateSource, EndpointRouting, HostnameAssignment};

/// Validated Endpoint role input from a Managed-session snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointManagedInput {
    pub routing: EndpointRouting,
    pub relays: Vec<RelayAddress>,
    /// This caller's directory of names. It only resolves what this Endpoint calls and never
    /// admits anyone. Omitted means empty.
    pub peers: Vec<(String, EndpointIdentity)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputError {
    MissingTunnels,
    MissingRelays,
    /// Names the field path, such as `tunnels[3].visitor_hostnames[7]`, and a fixed reason. It never
    /// carries an input value, because rejection reasons are logged.
    InvalidShape(String),
    LimitExceeded {
        limit: ManagedSessionLimitKind,
        value: usize,
        max: usize,
    },
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTunnels => formatter.write_str("relay input omitted tunnels"),
            Self::MissingRelays => formatter.write_str("endpoint input omitted relays"),
            Self::InvalidShape(message) => formatter.write_str(message),
            Self::LimitExceeded { limit, value, max } => write!(
                formatter,
                "input {} limit exceeded: value={value} max={max}",
                limit.as_str()
            ),
        }
    }
}

impl std::error::Error for InputError {}

#[derive(Debug, Deserialize)]
struct RawRelayInput {
    #[serde(default, deserialize_with = "present")]
    tunnels: Option<Vec<RawRelayTunnel>>,
    #[serde(default, deserialize_with = "present")]
    replacement_generation: Option<String>,
    #[serde(default)]
    drain: bool,
    #[serde(default, deserialize_with = "present")]
    change_seq: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawRelayTunnel {
    id: Option<String>,
    // `null` must not pass for a Tunnel without Visitors.
    #[serde(default, deserialize_with = "present")]
    visitor_hostnames: Option<Vec<String>>,
    allow_hosts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    allow_peers: Option<Vec<String>>,
    /// Absent keeps the behaviour from before the field existed, like the Static default.
    #[serde(default, deserialize_with = "present")]
    http_redirect: Option<bool>,
    /// Absent allows every Visitor source; explicit `null` is rejected by `present`.
    #[serde(default, deserialize_with = "present")]
    visitor_networks: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RawEndpointInput<'a> {
    #[serde(borrow)]
    routing: Option<&'a serde_json::value::RawValue>,
    #[serde(default, deserialize_with = "present")]
    relays: Option<Vec<String>>,
    #[serde(default)]
    peers: RawDirectory,
}

/// `peers` as given, so a repeated name is seen before anything is keyed by it.
#[derive(Debug, Default)]
struct RawDirectory(Vec<(String, String)>);

impl<'de> Deserialize<'de> for RawDirectory {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;

        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = RawDirectory;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object of names and keys")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(RawDirectory(entries))
            }
        }

        deserializer.deserialize_map(Entries)
    }
}

/// Keep a present field present, so an explicit `null` is rejected rather than read as absent.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Whether `input` is a JSON object. serde also reads a struct from an array, which the
/// protocol does not allow; like any non-object, it has none of the role's fields.
fn is_object(input: &str) -> bool {
    input
        .trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
}

fn limit_exceeded(limit: ManagedSessionLimitKind, value: usize, max: usize) -> InputError {
    InputError::LimitExceeded { limit, value, max }
}

/// What every Relay input holds once its counts are known to be bounded.
struct RelayEnvelope {
    tunnels: Vec<RawRelayTunnel>,
    replacement_generation: Option<RelayRuntimeGeneration>,
    drain: bool,
    change_seq: Option<u64>,
}

/// Unknown fields are skipped and a repeated known field is rejected. A decode error maps to
/// a fixed reason: serde's message can quote the input, and rejection reasons are logged.
fn decode_relay_input(
    input: &str,
    limits: &ManagedSessionLimits,
) -> Result<RelayEnvelope, InputError> {
    if !is_object(input) {
        return Err(InputError::MissingTunnels);
    }
    let raw: RawRelayInput = serde_json::from_str(input).map_err(|_| {
        InputError::InvalidShape("relay input was not a JSON object with tunnel entries".into())
    })?;
    let Some(tunnels) = raw.tunnels else {
        return Err(InputError::MissingTunnels);
    };
    if tunnels.len() > limits.max_tunnels {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::Tunnels,
            tunnels.len(),
            limits.max_tunnels,
        ));
    }

    let replacement_generation = raw
        .replacement_generation
        .map(|value| {
            RelayRuntimeGeneration::parse(&value).ok_or_else(|| {
                InputError::InvalidShape(
                    "relay input replacement_generation was not a canonical lowercase UUIDv7"
                        .into(),
                )
            })
        })
        .transpose()?;
    if raw.change_seq == Some(0) {
        return Err(InputError::InvalidShape(
            "relay input change_seq must be a positive integer".into(),
        ));
    }
    Ok(RelayEnvelope {
        tunnels,
        replacement_generation,
        drain: raw.drain,
        change_seq: raw.change_seq,
    })
}

/// Entries counted across all tunnels of one input.
#[derive(Default)]
struct RelayTotals {
    public_hostnames: usize,
    endpoint_identities: usize,
    visitor_networks: usize,
}

/// Parse and validate Relay snapshot `input`, given as the raw JSON text of that object. A
/// Tunnel admits Visitors, peers or both.
pub fn parse_relay_input(
    input: &str,
    limits: &ManagedSessionLimits,
) -> Result<RelayManagedInput, InputError> {
    let raw = decode_relay_input(input, limits)?;
    let mut tunnels = Vec::with_capacity(raw.tunnels.len());
    let mut policies = Vec::with_capacity(raw.tunnels.len());
    let mut totals = RelayTotals::default();
    let mut total_callers = 0;
    for (index, mut tunnel) in raw.tunnels.into_iter().enumerate() {
        let callers = tunnel
            .allow_peers
            .take()
            .map(|callers| parse_callers(index, &callers, limits, &mut total_callers))
            .transpose()?;
        if tunnel.visitor_hostnames.is_none() {
            let reason = if callers.is_none() {
                Some(" needs visitor_hostnames, allow_peers or both")
            } else if tunnel.http_redirect.is_some() {
                Some(".http_redirect requires visitor_hostnames")
            } else if tunnel.visitor_networks.is_some() {
                Some(".visitor_networks requires visitor_hostnames")
            } else {
                None
            };
            if let Some(reason) = reason {
                return Err(InputError::InvalidShape(format!(
                    "tunnels[{index}]{reason}"
                )));
            }
        }
        tunnels.push(parse_relay_tunnel(index, tunnel, limits, &mut totals)?);
        policies.push(callers);
    }
    validate_unique_tunnels(&tunnels)?;

    Ok(RelayManagedInput {
        tunnels: tunnels.into_iter().zip(policies).collect(),
        replacement_generation: raw.replacement_generation,
        drain: raw.drain,
        change_seq: raw.change_seq,
    })
}

/// The distinct caller keys of one tunnel, in the order given.
fn parse_callers(
    index: usize,
    raw_callers: &[String],
    limits: &ManagedSessionLimits,
    total_callers: &mut usize,
) -> Result<Vec<EndpointIdentity>, InputError> {
    let mut seen = HashSet::new();
    let mut callers = Vec::new();
    for (position, caller) in raw_callers.iter().enumerate() {
        let caller = caller.parse::<EndpointIdentity>().map_err(|error| {
            InputError::InvalidShape(format!(
                "tunnels[{index}].allow_peers[{position}] is invalid: {error}"
            ))
        })?;
        if seen.insert(caller.clone()) {
            callers.push(caller);
        }
    }
    if callers.len() > limits.max_allow_peers_per_tunnel {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::AllowPeersPerTunnel,
            callers.len(),
            limits.max_allow_peers_per_tunnel,
        ));
    }
    *total_callers += callers.len();
    if *total_callers > limits.max_allow_peers_total {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::AllowPeersTotal,
            *total_callers,
            limits.max_allow_peers_total,
        ));
    }
    Ok(callers)
}

/// Decodes like [`decode_relay_input`].
fn decode_endpoint_input(input: &str) -> Result<RawEndpointInput<'_>, InputError> {
    if !is_object(input) {
        return Err(InputError::MissingRelays);
    }
    serde_json::from_str(input).map_err(|_| {
        InputError::InvalidShape("endpoint input was not a JSON object with relays".into())
    })
}

/// Parse and validate Endpoint snapshot `input`, given as the raw JSON text of that object: the
/// ordered Relay addresses, Visitor routing policy and directory of peers to call by name.
pub fn parse_endpoint_input(
    input: &str,
    limits: &ManagedSessionLimits,
) -> Result<EndpointManagedInput, InputError> {
    let raw = decode_endpoint_input(input)?;
    Ok(EndpointManagedInput {
        relays: parse_relays(raw.relays, limits)?,
        peers: parse_directory(raw.peers, limits)?,
        routing: routing::parse(raw.routing, limits)?,
    })
}

fn parse_directory(
    raw: RawDirectory,
    limits: &ManagedSessionLimits,
) -> Result<Vec<(String, EndpointIdentity)>, InputError> {
    let RawDirectory(entries) = raw;
    if entries.len() > limits.max_peers {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::Peers,
            entries.len(),
            limits.max_peers,
        ));
    }
    let mut names = HashSet::new();
    let mut peers = Vec::with_capacity(entries.len());
    for (position, (name, key)) in entries.into_iter().enumerate() {
        let invalid =
            |reason: &str| InputError::InvalidShape(format!("peers[{position}] {reason}"));
        if !valid_alias(&name) {
            return Err(invalid("has an invalid name"));
        }
        if !names.insert(name.clone()) {
            return Err(invalid("repeats a name"));
        }
        let key = key.parse().map_err(|error: ParseEndpointIdentityError| {
            invalid(&format!("is invalid: {error}"))
        })?;
        peers.push((name, key));
    }
    Ok(peers)
}

fn parse_relays(
    raw_addresses: Option<Vec<String>>,
    limits: &ManagedSessionLimits,
) -> Result<Vec<RelayAddress>, InputError> {
    let Some(raw_addresses) = raw_addresses else {
        return Err(InputError::MissingRelays);
    };
    if raw_addresses.len() > limits.max_relay_addresses {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::RelayAddresses,
            raw_addresses.len(),
            limits.max_relay_addresses,
        ));
    }

    let mut relays = Vec::with_capacity(raw_addresses.len());
    for (index, address) in raw_addresses.into_iter().enumerate() {
        let parsed = RelayAddress::parse(&address).map_err(|error| {
            InputError::InvalidShape(format!("relays[{index}] is invalid: {error}"))
        })?;
        relays.push(parsed);
    }

    validate_unique_relays(&relays)?;
    Ok(relays)
}

/// Parses one tunnel. Omitted `visitor_hostnames` read as none; callers decide whether the
/// tunnel may go without.
fn parse_relay_tunnel(
    index: usize,
    tunnel: RawRelayTunnel,
    limits: &ManagedSessionLimits,
    totals: &mut RelayTotals,
) -> Result<RelayTunnelConfig, InputError> {
    let Some(raw_id) = tunnel.id else {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}] omitted id"
        )));
    };
    let id = TunnelId::parse(&raw_id).map_err(|error| {
        InputError::InvalidShape(format!("tunnels[{index}].id is invalid: {error}"))
    })?;

    if tunnel.visitor_hostnames.as_ref().is_some_and(Vec::is_empty) {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}].visitor_hostnames must not be empty"
        )));
    }
    let raw_hostnames = tunnel.visitor_hostnames.unwrap_or_default();

    let Some(raw_identities) = tunnel.allow_hosts else {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}] omitted allow_hosts"
        )));
    };
    if raw_identities.is_empty() {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}].allow_hosts must not be empty"
        )));
    }

    if raw_hostnames.len() > limits.max_public_hostnames_per_tunnel {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::PublicHostnamesPerTunnel,
            raw_hostnames.len(),
            limits.max_public_hostnames_per_tunnel,
        ));
    }
    if raw_identities.len() > limits.max_endpoint_identities_per_tunnel {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::EndpointIdentitiesPerTunnel,
            raw_identities.len(),
            limits.max_endpoint_identities_per_tunnel,
        ));
    }

    let new_public_hostnames_total = totals.public_hostnames.saturating_add(raw_hostnames.len());
    if new_public_hostnames_total > limits.max_public_hostnames_total {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::PublicHostnamesTotal,
            new_public_hostnames_total,
            limits.max_public_hostnames_total,
        ));
    }
    let new_endpoint_identities_total = totals
        .endpoint_identities
        .saturating_add(raw_identities.len());
    if new_endpoint_identities_total > limits.max_endpoint_identities_total {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::EndpointIdentitiesTotal,
            new_endpoint_identities_total,
            limits.max_endpoint_identities_total,
        ));
    }

    let mut public_hostnames = Vec::with_capacity(raw_hostnames.len());
    for (position, hostname) in raw_hostnames.iter().enumerate() {
        let parsed = PublicHostnamePattern::try_from(hostname.as_str()).map_err(|error| {
            InputError::InvalidShape(format!(
                "tunnels[{index}].visitor_hostnames[{position}] is invalid: {error}"
            ))
        })?;
        public_hostnames.push(parsed);
    }

    let mut authorized_endpoint_identities = Vec::with_capacity(raw_identities.len());
    for (position, identity) in raw_identities.iter().enumerate() {
        let parsed = identity.parse::<EndpointIdentity>().map_err(|error| {
            InputError::InvalidShape(format!(
                "tunnels[{index}].allow_hosts[{position}] is invalid: {error}"
            ))
        })?;
        authorized_endpoint_identities.push(parsed);
    }

    let new_visitor_networks_total = match &tunnel.visitor_networks {
        Some(raw_networks) => {
            if raw_networks.len() > limits.max_visitor_networks_per_tunnel {
                return Err(limit_exceeded(
                    ManagedSessionLimitKind::VisitorNetworksPerTunnel,
                    raw_networks.len(),
                    limits.max_visitor_networks_per_tunnel,
                ));
            }
            let total = totals.visitor_networks.saturating_add(raw_networks.len());
            if total > limits.max_visitor_networks_total {
                return Err(limit_exceeded(
                    ManagedSessionLimitKind::VisitorNetworksTotal,
                    total,
                    limits.max_visitor_networks_total,
                ));
            }
            total
        }
        None => totals.visitor_networks,
    };

    let visitor_networks = match tunnel.visitor_networks {
        Some(raw_networks) => {
            let mut parsed = Vec::with_capacity(raw_networks.len());
            for (position, network) in raw_networks.iter().enumerate() {
                let network = network.parse::<crate::VisitorNetwork>().map_err(|error| {
                    InputError::InvalidShape(format!(
                        "tunnels[{index}].visitor_networks[{position}] is invalid: {error}"
                    ))
                })?;
                parsed.push(network);
            }
            Some(parsed)
        }
        None => None,
    };

    totals.public_hostnames = new_public_hostnames_total;
    totals.endpoint_identities = new_endpoint_identities_total;
    totals.visitor_networks = new_visitor_networks_total;

    Ok(RelayTunnelConfig {
        id: Some(id),
        public_hostnames,
        authorized_endpoint_identities,
        http_redirect: tunnel.http_redirect.unwrap_or(true),
        visitor_networks,
    })
}

fn validate_unique_tunnels(tunnels: &[RelayTunnelConfig]) -> Result<(), InputError> {
    validate_unique_tunnel_ids(tunnels)?;
    validate_unique_public_hostnames(tunnels)?;
    validate_unique_endpoint_identities(tunnels)
}

fn validate_unique_tunnel_ids(tunnels: &[RelayTunnelConfig]) -> Result<(), InputError> {
    let mut seen = HashSet::new();
    for (index, tunnel) in tunnels.iter().enumerate() {
        let Some(id) = tunnel.id.as_ref() else {
            return Err(InputError::InvalidShape(
                "managed tunnels must include an id".into(),
            ));
        };
        if !seen.insert(id) {
            return Err(InputError::InvalidShape(format!(
                "tunnel ids must be unique across all tunnels: tunnels[{index}].id"
            )));
        }
    }
    Ok(())
}

fn validate_unique_public_hostnames(tunnels: &[RelayTunnelConfig]) -> Result<(), InputError> {
    let mut seen = PublicHostnameMap::default();
    for (index, tunnel) in tunnels.iter().enumerate() {
        for (position, hostname) in tunnel.public_hostnames.iter().enumerate() {
            if seen.insert(hostname.clone(), ()).is_err() {
                return Err(InputError::InvalidShape(format!(
                    "visitor_hostnames must be unique after normalization: \
                     tunnels[{index}].visitor_hostnames[{position}]"
                )));
            }
        }
    }
    Ok(())
}

fn validate_unique_endpoint_identities(tunnels: &[RelayTunnelConfig]) -> Result<(), InputError> {
    let mut seen = HashSet::new();
    for (index, tunnel) in tunnels.iter().enumerate() {
        for (position, identity) in tunnel.authorized_endpoint_identities.iter().enumerate() {
            if !seen.insert(identity) {
                return Err(InputError::InvalidShape(format!(
                    "allow_hosts must be unique across all tunnels: \
                     tunnels[{index}].allow_hosts[{position}]"
                )));
            }
        }
    }
    Ok(())
}

fn validate_unique_relays(addresses: &[RelayAddress]) -> Result<(), InputError> {
    let mut seen = HashSet::new();
    for (index, address) in addresses.iter().enumerate() {
        if !seen.insert((address.hostname().as_str(), address.port())) {
            return Err(InputError::InvalidShape(format!(
                "relays contains a duplicate Relay address: relays[{index}]"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod peer_tests;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{EndpointManagedInput, InputError, RelayManagedInput};
    use crate::managed_session::limits::{ManagedSessionLimitKind, ManagedSessionLimits};
    use crate::{EndpointIdentity, PublicHostname, RelayAddress, RelayTunnelConfig, TunnelId};

    pub(super) const IDENTITY_A: &str =
        "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
    pub(super) const IDENTITY_B: &str =
        "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";

    /// A distinct, valid `rw1` Endpoint identity for each index.
    pub(super) fn indexed_identity_text(index: usize) -> String {
        let mut fingerprint = [0_u8; 32];
        fingerprint[24..].copy_from_slice(&(index as u64).to_be_bytes());
        bech32::encode_lower::<bech32::Bech32m>(bech32::Hrp::parse_unchecked("rw"), &fingerprint)
            .unwrap()
    }

    pub(super) fn default_limits() -> ManagedSessionLimits {
        ManagedSessionLimits::default()
    }

    fn parse_relay_input(
        input: serde_json::Value,
        limits: &ManagedSessionLimits,
    ) -> Result<RelayManagedInput, InputError> {
        super::parse_relay_input(&input.to_string(), limits)
    }

    fn parse_endpoint_input(
        input: serde_json::Value,
        limits: &ManagedSessionLimits,
    ) -> Result<EndpointManagedInput, InputError> {
        super::parse_endpoint_input(&input.to_string(), limits)
    }

    fn two_tunnel_json() -> serde_json::Value {
        json!({
            "tunnels": [
                {
                    "id": "t1",
                    "visitor_hostnames": ["app.example.test"],
                    "allow_hosts": [IDENTITY_A],
                    "http_redirect": true,
                },
                {
                    "id": "t2",
                    "visitor_hostnames": ["api.example.test"],
                    "allow_hosts": [IDENTITY_B],
                    "http_redirect": true,
                },
            ]
        })
    }

    #[test]
    fn relay_input_accepts_empty_tunnels() {
        let input = parse_relay_input(json!({"tunnels": []}), &default_limits()).unwrap();
        assert_eq!(
            input,
            RelayManagedInput {
                tunnels: vec![],
                replacement_generation: None,
                drain: false,
                change_seq: None,
            }
        );
    }

    #[test]
    fn relay_input_accepts_an_optional_replacement_generation() {
        let input = parse_relay_input(
            json!({"tunnels": [], "replacement_generation": "01928f3e-9c1d-7fed-9cba-9876543210fe"}),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(
            input.replacement_generation.map(|value| value.to_string()),
            Some("01928f3e-9c1d-7fed-9cba-9876543210fe".to_owned())
        );
    }

    #[test]
    fn relay_input_accepts_positive_change_seq_and_rejects_zero_null_or_wrong_types() {
        let absent = parse_relay_input(json!({"tunnels": []}), &default_limits()).unwrap();
        assert_eq!(absent.change_seq, None);

        let one =
            parse_relay_input(json!({"tunnels": [], "change_seq": 1}), &default_limits()).unwrap();
        assert_eq!(one.change_seq, Some(1));

        let max = parse_relay_input(
            json!({"tunnels": [], "change_seq": u64::MAX}),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(max.change_seq, Some(u64::MAX));

        for invalid in [
            json!({"tunnels": [], "change_seq": 0}),
            json!({"tunnels": [], "change_seq": null}),
            json!({"tunnels": [], "change_seq": -1}),
            json!({"tunnels": [], "change_seq": "1"}),
            json!({"tunnels": [], "change_seq": 1.5}),
            json!({"tunnels": [], "change_seq": true}),
            json!({"tunnels": [], "change_seq": []}),
            json!({"tunnels": [], "change_seq": {}}),
        ] {
            let error = parse_relay_input(invalid.clone(), &default_limits())
                .expect_err(&format!("invalid change_seq must be rejected: {invalid}"));
            assert!(
                matches!(error, InputError::InvalidShape(_)),
                "unexpected error for {invalid}: {error:?}"
            );
        }
    }

    #[test]
    fn relay_input_accepts_an_optional_boolean_drain() {
        for (input, drain) in [
            (json!({"tunnels": []}), false),
            (json!({"tunnels": [], "drain": false}), false),
            (json!({"tunnels": [], "drain": true}), true),
        ] {
            assert_eq!(
                parse_relay_input(input, &default_limits()).unwrap().drain,
                drain
            );
        }
        for value in [json!(null), json!("true"), json!(1)] {
            let error =
                parse_relay_input(json!({"tunnels": [], "drain": value}), &default_limits())
                    .unwrap_err();
            assert!(matches!(error, InputError::InvalidShape(_)), "{value}");
        }
    }

    fn one_tunnel_with(http_redirect: Option<serde_json::Value>) -> serde_json::Value {
        let mut tunnel = json!({
            "id": "t1",
            "visitor_hostnames": ["app.example.test"],
            "allow_hosts": [IDENTITY_A],
        });
        if let Some(value) = http_redirect {
            tunnel["http_redirect"] = value;
        }
        json!({"tunnels": [tunnel]})
    }

    #[test]
    fn relay_input_http_redirect_defaults_to_true_and_must_be_a_boolean() {
        for value in [true, false] {
            let input =
                parse_relay_input(one_tunnel_with(Some(json!(value))), &default_limits()).unwrap();
            assert_eq!(input.tunnels[0].0.http_redirect, value);
        }
        assert!(
            parse_relay_input(one_tunnel_with(None), &default_limits())
                .unwrap()
                .tunnels[0]
                .0
                .http_redirect
        );
        for value in [
            json!(null),
            json!("true"),
            json!(1),
            json!([true]),
            json!({}),
        ] {
            assert_eq!(
                parse_relay_input(one_tunnel_with(Some(value.clone())), &default_limits())
                    .unwrap_err(),
                InputError::InvalidShape(
                    "relay input was not a JSON object with tunnel entries".into()
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn relay_input_visitor_networks_omitted_empty_valid_and_rejects_null_wrong_type_and_bad_cidrs()
    {
        let omitted = parse_relay_input(one_tunnel_with(None), &default_limits()).unwrap();
        assert_eq!(omitted.tunnels[0].0.visitor_networks, None);

        let with_networks = |value: serde_json::Value| {
            json!({"tunnels": [{
                "id": "t1",
                "visitor_hostnames": ["app.example.test"],
                "allow_hosts": [IDENTITY_A],
                "visitor_networks": value,
            }]})
        };

        let empty = parse_relay_input(with_networks(json!([])), &default_limits()).unwrap();
        assert_eq!(empty.tunnels[0].0.visitor_networks, Some(Vec::new()));

        let populated = parse_relay_input(
            with_networks(json!(["203.0.113.0/24", "2001:db8::/32"])),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(
            populated.tunnels[0].0.visitor_networks,
            Some(vec![
                "203.0.113.0/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ])
        );

        for bad_type in [
            json!(null),
            json!("203.0.113.0/24"),
            json!(1),
            json!(true),
            json!([123]),
            json!({}),
        ] {
            assert_eq!(
                parse_relay_input(with_networks(bad_type.clone()), &default_limits()).unwrap_err(),
                InputError::InvalidShape(
                    "relay input was not a JSON object with tunnel entries".into()
                ),
                "{bad_type}"
            );
        }

        for bad_cidr in [
            "203.0.113.42",
            "2001:db8::1",
            "::ffff:203.0.113.0/120",
            "bad",
        ] {
            let error = parse_relay_input(
                with_networks(json!(["198.51.100.0/24", bad_cidr])),
                &default_limits(),
            )
            .unwrap_err();
            let message = error.to_string();
            assert!(
                message.starts_with("tunnels[0].visitor_networks[1] is invalid: "),
                "{bad_cidr}: {message}"
            );
            assert!(
                !message.contains(bad_cidr),
                "rejection must not echo raw value `{bad_cidr}`: {message}"
            );
        }
    }

    #[test]
    fn relay_input_enforces_visitor_networks_per_tunnel_and_total_caps() {
        let mut limits = default_limits();
        limits.max_visitor_networks_per_tunnel = 2;
        limits.max_visitor_networks_total = 3;

        let over_per_tunnel = parse_relay_input(
            json!({"tunnels": [{
                "id": "t1",
                "visitor_hostnames": ["app.example.test"],
                "allow_hosts": [IDENTITY_A],
                "visitor_networks": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
            }]}),
            &limits,
        )
        .unwrap_err();
        assert_eq!(
            over_per_tunnel,
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::VisitorNetworksPerTunnel,
                value: 3,
                max: 2,
            }
        );

        let over_total = parse_relay_input(
            json!({"tunnels": [
                {
                    "id": "t1",
                    "visitor_hostnames": ["a.example.test"],
                    "allow_hosts": [IDENTITY_A],
                    "visitor_networks": ["192.0.2.0/24", "198.51.100.0/24"],
                },
                {
                    "id": "t2",
                    "visitor_hostnames": ["b.example.test"],
                    "allow_hosts": [IDENTITY_B],
                    "visitor_networks": ["203.0.113.0/24", "2001:db8::/32"],
                }
            ]}),
            &limits,
        )
        .unwrap_err();
        assert_eq!(
            over_total,
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::VisitorNetworksTotal,
                value: 4,
                max: 3,
            }
        );
    }

    #[test]
    fn relay_input_rejects_an_invalid_replacement_generation() {
        for value in [
            json!(null),
            json!(7),
            json!(["01928f3e-9c1d-7fed-9cba-9876543210fe"]),
            json!("01928f3e"),
            json!("01928F3E-9C1D-7FED-9CBA-9876543210FE"),
            json!("01928f3e-9c1d-4fed-9cba-9876543210fe"),
            json!("fedcba9876543210fedcba9876543210"),
        ] {
            let error = parse_relay_input(
                json!({"tunnels": [], "replacement_generation": value}),
                &default_limits(),
            )
            .unwrap_err();
            assert!(matches!(error, InputError::InvalidShape(_)), "{value}");
        }
    }

    #[test]
    fn relay_input_accepts_plural_fields_and_normalizes_hostnames() {
        let input = parse_relay_input(
            json!({
                "tunnels": [{
                    "id": "tunnel-a",
                    "visitor_hostnames": ["App.Example.Test."],
                    "allow_hosts": [IDENTITY_A],
                    "http_redirect": true,
                    "ignored": true
                }]
            }),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(
            input,
            RelayManagedInput {
                tunnels: vec![(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-a").unwrap()),
                        public_hostnames: vec![
                            PublicHostname::try_from("app.example.test").unwrap().into()
                        ],
                        authorized_endpoint_identities: vec![
                            IDENTITY_A.parse::<EndpointIdentity>().unwrap()
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None
                )],
                replacement_generation: None,
                drain: false,
                change_seq: None,
            }
        );
    }

    fn tunnel_patterns(input: &RelayManagedInput) -> Vec<Vec<String>> {
        input
            .tunnels
            .iter()
            .map(|(tunnel, _)| {
                tunnel
                    .public_hostnames
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .collect()
    }

    #[test]
    fn relay_input_accepts_wildcards_beside_exact_carve_outs() {
        let input = parse_relay_input(
            json!({
                "tunnels": [
                    {"id": "t1", "visitor_hostnames": ["*.Preview.Example.Test.", "a.preview.example.test"], "allow_hosts": [IDENTITY_A], "http_redirect": true},
                    {"id": "t2", "visitor_hostnames": ["b.preview.example.test"], "allow_hosts": [IDENTITY_B], "http_redirect": true}
                ]
            }),
            &default_limits(),
        )
        .unwrap();

        assert_eq!(
            tunnel_patterns(&input),
            [
                vec!["*.preview.example.test", "a.preview.example.test"],
                vec!["b.preview.example.test"],
            ]
        );
    }

    #[test]
    fn relay_input_rejects_duplicate_and_malformed_wildcards() {
        let duplicate = parse_relay_input(
            json!({
                "tunnels": [
                    {"id": "t1", "visitor_hostnames": ["*.example.test"], "allow_hosts": [IDENTITY_A], "http_redirect": true},
                    {"id": "t2", "visitor_hostnames": ["*.EXAMPLE.test"], "allow_hosts": [IDENTITY_B], "http_redirect": true}
                ]
            }),
            &default_limits(),
        )
        .unwrap_err();
        assert_eq!(
            duplicate,
            InputError::InvalidShape(
                "visitor_hostnames must be unique after normalization: tunnels[1].visitor_hostnames[0]".to_owned()
            )
        );

        let malformed = parse_relay_input(
            json!({"tunnels": [{"id": "t1", "visitor_hostnames": ["*.test"], "allow_hosts": [IDENTITY_A], "http_redirect": true}]}),
            &default_limits(),
        )
        .unwrap_err();
        assert!(
            matches!(&malformed, InputError::InvalidShape(message) if message.contains("wildcards must cover a parent of at least two labels")),
            "{malformed:?}"
        );
    }

    #[test]
    fn relay_input_rejects_single_label_tunnel_hostnames() {
        let error = parse_relay_input(
            json!({"tunnels": [{"id": "t1", "visitor_hostnames": ["app.example.test", "app"], "allow_hosts": [IDENTITY_A], "http_redirect": true}]}),
            &default_limits(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            InputError::InvalidShape(
                "tunnels[0].visitor_hostnames[1] is invalid: Public hostnames must be fully qualified (at least two labels)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn relay_input_counts_each_wildcard_once_against_hostname_limits() {
        let limits = ManagedSessionLimits {
            max_public_hostnames_per_tunnel: 2,
            max_public_hostnames_total: 2,
            ..default_limits()
        };
        let input = json!({
            "tunnels": [{"id": "t1", "visitor_hostnames": ["*.example.test", "app.example.test"], "allow_hosts": [IDENTITY_A], "http_redirect": true}]
        });

        assert!(parse_relay_input(input, &limits).is_ok());
    }

    #[test]
    fn relay_input_rejects_missing_or_empty_entry_collections() {
        assert_eq!(
            parse_relay_input(json!({}), &default_limits()).unwrap_err(),
            InputError::MissingTunnels
        );
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"visitor_hostnames": ["app.example.test"], "allow_hosts": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("omitted id")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "allow_hosts": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("visitor_hostnames")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "visitor_hostnames": ["app.example.test"]}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("allow_hosts")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "visitor_hostnames": [], "allow_hosts": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("hostnames must not be empty")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "visitor_hostnames": ["app.example.test"], "allow_hosts": [], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("allow_hosts must not be empty")
        ));
    }

    #[test]
    fn relay_input_ignores_the_v0_3_tunnel_field_names() {
        assert_eq!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "hostnames": ["app.example.test"], "allow_hosts": [IDENTITY_A]}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(
                "tunnels[0] needs visitor_hostnames, allow_peers or both".to_owned()
            )
        );
        assert_eq!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "visitor_hostnames": ["app.example.test"], "authorized_identities": [IDENTITY_A]}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape("tunnels[0] omitted allow_hosts".to_owned())
        );
        // A Control may send both spellings during rollout; Core reads only the new one.
        assert!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "t1",
                        "visitor_hostnames": ["app.example.test"],
                        "allow_hosts": [IDENTITY_A],
                        "hostnames": ["ignored.example.test"],
                        "authorized_identities": ["ignored"]
                    }]
                }),
                &default_limits(),
            )
            .is_ok()
        );
    }

    #[test]
    fn relay_input_rejects_invalid_and_duplicate_tunnel_ids() {
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "bad id",
                        "visitor_hostnames": ["app.example.test"],
                        "allow_hosts": [IDENTITY_A],
                        "http_redirect": true
                    }]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("id is invalid")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [
                        {
                            "id": "same",
                            "visitor_hostnames": ["app.example.test"],
                            "allow_hosts": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "same",
                            "visitor_hostnames": ["api.example.test"],
                            "allow_hosts": [IDENTITY_B],
                            "http_redirect": true
                        }
                    ]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("tunnel ids must be unique")
        ));
    }

    #[test]
    fn relay_input_rejects_identities_outside_the_canonical_form_without_echoing_them() {
        let identity = IDENTITY_A.to_ascii_uppercase();
        let error = parse_relay_input(
            json!({
                "tunnels": [{
                    "id": "t1",
                    "visitor_hostnames": ["app.example.test"],
                    "allow_hosts": [identity],
                }]
            }),
            &default_limits(),
        )
        .unwrap_err();

        assert_eq!(
            error,
            InputError::InvalidShape(
                "tunnels[0].allow_hosts[0] is invalid: endpoint identity must start with `rw1`"
                    .to_owned()
            )
        );
        assert!(!error.to_string().contains(&identity), "{error}");
    }

    #[test]
    fn relay_input_rejects_duplicate_hostnames_and_identities() {
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [
                        {
                            "id": "t1",
                            "visitor_hostnames": ["app.example.test"],
                            "allow_hosts": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "t2",
                            "visitor_hostnames": ["App.Example.Test."],
                            "allow_hosts": [IDENTITY_B],
                            "http_redirect": true
                        }
                    ]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("hostnames must be unique")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [
                        {
                            "id": "t1",
                            "visitor_hostnames": ["app.example.test"],
                            "allow_hosts": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "t2",
                            "visitor_hostnames": ["api.example.test"],
                            "allow_hosts": [IDENTITY_A],
                            "http_redirect": true
                        }
                    ]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("allow_hosts must be unique")
        ));
    }

    #[test]
    fn relay_input_rejects_tunnel_count_over_limit() {
        let limits = ManagedSessionLimits {
            max_tunnels: 1,
            ..default_limits()
        };
        assert_eq!(
            parse_relay_input(two_tunnel_json(), &limits).unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::Tunnels,
                value: 2,
                max: 1,
            }
        );
    }

    #[test]
    fn relay_input_rejects_public_hostnames_per_tunnel_over_limit() {
        let limits = ManagedSessionLimits {
            max_public_hostnames_per_tunnel: 1,
            ..default_limits()
        };
        assert_eq!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "t1",
                        "visitor_hostnames": ["app.example.test", "api.example.test"],
                        "allow_hosts": [IDENTITY_A],
                        "http_redirect": true,
                    }]
                }),
                &limits,
            )
            .unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::PublicHostnamesPerTunnel,
                value: 2,
                max: 1,
            }
        );
    }

    #[test]
    fn relay_input_rejects_endpoint_identities_per_tunnel_over_limit() {
        let limits = ManagedSessionLimits {
            max_endpoint_identities_per_tunnel: 1,
            ..default_limits()
        };
        assert_eq!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "t1",
                        "visitor_hostnames": ["app.example.test"],
                        "allow_hosts": [IDENTITY_A, IDENTITY_B],
                        "http_redirect": true,
                    }]
                }),
                &limits,
            )
            .unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::EndpointIdentitiesPerTunnel,
                value: 2,
                max: 1,
            }
        );
    }

    #[test]
    fn relay_input_rejects_public_hostnames_total_over_limit() {
        let limits = ManagedSessionLimits {
            max_public_hostnames_total: 1,
            ..default_limits()
        };
        assert_eq!(
            parse_relay_input(two_tunnel_json(), &limits).unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::PublicHostnamesTotal,
                value: 2,
                max: 1,
            }
        );
    }

    #[test]
    fn relay_input_rejects_endpoint_identities_total_over_limit() {
        let limits = ManagedSessionLimits {
            max_endpoint_identities_total: 1,
            ..default_limits()
        };
        assert_eq!(
            parse_relay_input(two_tunnel_json(), &limits).unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::EndpointIdentitiesTotal,
                value: 2,
                max: 1,
            }
        );
    }

    #[test]
    fn endpoint_input_accepts_empty_relays() {
        let input = parse_endpoint_input(
            json!({"routing":{"policy":"local"},"relays": []}),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(
            input,
            EndpointManagedInput {
                routing: crate::EndpointRouting::Local,
                relays: vec![],
                peers: Vec::new()
            }
        );
    }

    #[test]
    fn endpoint_input_parses_dns_optional_port_and_defaults_to_443() {
        let input = parse_endpoint_input(
            json!({
                "routing":{"policy":"local"},"relays": ["Tunnel.Example.Test.", "other.example.test:8443"],
                "ignored": 1
            }),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(
            input.relays,
            vec![
                RelayAddress::parse("tunnel.example.test").unwrap(),
                RelayAddress::parse("other.example.test:8443").unwrap(),
            ]
        );
        assert_eq!(input.relays[0].port(), 443);
    }

    #[test]
    fn endpoint_input_rejects_missing_duplicates_and_invalid_values() {
        assert_eq!(
            parse_endpoint_input(json!({}), &default_limits()).unwrap_err(),
            InputError::MissingRelays
        );
        assert!(matches!(
            parse_endpoint_input(
                json!({
                    "routing":{"policy":"local"},"relays": ["tunnel.example.test", "Tunnel.Example.Test."]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("duplicate")
        ));
        assert!(matches!(
            parse_endpoint_input(
                json!({"routing":{"policy":"local"},"relays": ["127.0.0.1"]}),
                &default_limits()
            )
            .unwrap_err(),
            InputError::InvalidShape(_)
        ));
        assert!(matches!(
            parse_endpoint_input(
                json!({"routing":{"policy":"local"},"relays": ["https://tunnel.example.test"]}),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(_)
        ));
    }

    #[test]
    fn endpoint_input_rejects_relay_address_count_over_limit() {
        let limits = ManagedSessionLimits {
            max_relay_addresses: 1,
            ..default_limits()
        };
        let error = parse_endpoint_input(
            json!({
                "routing":{"policy":"local"},"relays": ["a.example.test", "b.example.test"]
            }),
            &limits,
        )
        .unwrap_err();
        assert_eq!(
            error,
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::RelayAddresses,
                value: 2,
                max: 1,
            }
        );
        assert_eq!(
            error.to_string(),
            "input relay-addresses limit exceeded: value=2 max=1"
        );
    }

    /// A 253-byte hostname, unique per `index`.
    fn longest_hostname(index: usize) -> String {
        format!(
            "{index:05}{}.{}.{}.{}",
            "a".repeat(58),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        )
    }

    #[test]
    fn inputs_at_the_per_tunnel_and_relay_address_maximums_parse() {
        // 16 Tunnels of 256 hostnames reach the hostname total too.
        let tunnels = (0..16)
            .map(|tunnel| {
                json!({
                    "id": format!("{tunnel:05}{}", "t".repeat(123)),
                    "visitor_hostnames": (0..256).map(|host| longest_hostname(tunnel * 256 + host)).collect::<Vec<_>>(),
                    "allow_hosts": (0..64).map(|identity| indexed_identity_text(tunnel * 64 + identity)).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>();
        let input = parse_relay_input(json!({"tunnels": tunnels}), &default_limits()).unwrap();
        assert_eq!(input.tunnels.len(), 16);
        assert!(input.tunnels.iter().all(|tunnel| {
            tunnel.0.public_hostnames.len() == 256
                && tunnel.0.authorized_endpoint_identities.len() == 64
        }));

        let relays = (0..256)
            .map(|index| format!("{}:65535", longest_hostname(index)))
            .collect::<Vec<_>>();
        let input = parse_endpoint_input(
            json!({"routing":{"policy":"local"},"relays": relays}),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(input.relays.len(), 256);
    }
    #[test]
    fn a_repeated_known_field_is_rejected() {
        let shape = InputError::InvalidShape(
            "relay input was not a JSON object with tunnel entries".to_owned(),
        );
        assert_eq!(
            super::parse_relay_input(
                r#"{"tunnels":[],"drain":false,"drain":true}"#,
                &default_limits()
            )
            .unwrap_err(),
            shape
        );
        assert_eq!(
            super::parse_relay_input(
                &format!(
                    r#"{{"tunnels":[{{"id":"t1","id":"t2","visitor_hostnames":["app.example.test"],"allow_hosts":["{IDENTITY_A}"]}}]}}"#
                ),
                &default_limits(),
            )
            .unwrap_err(),
            shape
        );
        assert_eq!(
            super::parse_endpoint_input(
                r#"{"relays":[],"relays":["a.example.test"]}"#,
                &default_limits()
            )
            .unwrap_err(),
            InputError::InvalidShape("endpoint input was not a JSON object with relays".to_owned())
        );
    }

    #[test]
    fn unknown_fields_are_ignored_at_every_level() {
        let input = super::parse_relay_input(
            &format!(
                r#"{{"x":{{"y":[1,null,"z"]}},"tunnels":[{{"id":"t1","visitor_hostnames":["app.example.test"],"allow_hosts":["{IDENTITY_A}"],"x":[{{}}]}}]}}"#
            ),
            &default_limits(),
        )
        .unwrap();
        assert_eq!(input.tunnels.len(), 1);
        let input = super::parse_endpoint_input(
            r#"{"routing":{"policy":"local"},"relays":["a.example.test"],"x":{"y":[]}}"#,
            &default_limits(),
        )
        .unwrap();
        assert_eq!(input.relays.len(), 1);
    }
    #[test]
    fn input_that_is_not_an_object_omits_its_collection() {
        for input in ["[[]]", "[]", "null", "7", " [[\"a.example.test\"]]"] {
            assert_eq!(
                super::parse_relay_input(input, &default_limits()).unwrap_err(),
                InputError::MissingTunnels,
                "{input}"
            );
            assert_eq!(
                super::parse_endpoint_input(input, &default_limits()).unwrap_err(),
                InputError::MissingRelays,
                "{input}"
            );
        }
    }
}
