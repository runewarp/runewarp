//! Role-specific Managed-session snapshot input validation.
//!
//! Protocol JSON uses snake_case plural fields only. Validation reuses the same
//! Public-hostname, Endpoint-identity, and Relay-address normalization rules as
//! static configuration, while permitting an empty overall collection.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use super::limits::{ManagedSessionLimitKind, ManagedSessionLimits};

use crate::config::RelayTunnelConfig;
use crate::hostname::PublicHostnameMap;
use crate::tunnel::RelayRuntimeGeneration;
use crate::{EndpointIdentity, PublicHostnamePattern, RelayAddress, TunnelId};

/// Validated Relay role input from a Managed-session snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayManagedInput {
    pub tunnels: Vec<RelayTunnelConfig>,
    /// Replacement hint to advertise on Tunnel event streams; `None` clears it.
    pub replacement_generation: Option<RelayRuntimeGeneration>,
    /// Start the one-way drain. `false` or absent leaves the Relay as it is.
    pub drain: bool,
}

/// Validated Endpoint role input from a Managed-session snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointManagedInput {
    pub relays: Vec<RelayAddress>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputError {
    MissingTunnels,
    MissingRelays,
    /// Names the field path, such as `tunnels[3].hostnames[7]`, and a fixed reason. It never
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

/// One Relay Tunnel entry. Its loosely typed `http_redirect` stays raw so its own check names it.
struct RawRelayTunnel<'a> {
    id: Option<String>,
    hostnames: Option<Vec<String>>,
    authorized_identities: Option<Vec<String>>,
    http_redirect: Option<&'a RawValue>,
}

impl<'a> RawRelayTunnel<'a> {
    /// Decode one entry, or `None` when it or a typed field has another shape. A `null`
    /// field reads as omitted, except `http_redirect`, which must then be a boolean.
    fn decode(raw: &'a RawValue) -> Option<Self> {
        // An array entry gives the fields in this order, as serde reads a struct, with
        // `http_redirect` optional.
        let [id, hostnames, authorized_identities, http_redirect] = fields(
            raw.get(),
            ["id", "hostnames", "authorized_identities", "http_redirect"],
            3,
        )?;
        Some(Self {
            id: optional(id)?,
            hostnames: optional(hostnames)?,
            authorized_identities: optional(authorized_identities)?,
            http_redirect,
        })
    }
}

/// Read the raw values of the `names` fields of one JSON object, or `None` when `json` is
/// not one. Fields are read the way a JSON object tree reads them: a repeated field keeps its
/// last value and other fields are skipped unread. An array gives the fields in order, as
/// serde reads a struct from one, and must hold at least `required` and at most all of them.
fn fields<'a, const N: usize>(
    json: &'a str,
    names: [&'static str; N],
    required: usize,
) -> Option<[Option<&'a RawValue>; N]> {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    let values = Fields { names, required }
        .deserialize(&mut deserializer)
        .ok()?;
    deserializer.end().ok()?;
    Some(values)
}

struct Fields<const N: usize> {
    names: [&'static str; N],
    required: usize,
}

impl<'de, const N: usize> DeserializeSeed<'de> for Fields<N> {
    type Value = [Option<&'de RawValue>; N];

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_struct("fields", &[], self)
    }
}

impl<'de, const N: usize> Visitor<'de> for Fields<N> {
    type Value = [Option<&'de RawValue>; N];

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut values = [None; N];
        while let Some(field) = map.next_key_seed(FieldName(&self.names))? {
            match field {
                Some(index) => values[index] = Some(map.next_value()?),
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(values)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut values = [None; N];
        for (index, value) in values.iter_mut().enumerate() {
            match seq.next_element()? {
                Some(element) => *value = Some(element),
                None if index >= self.required => return Ok(values),
                None => return Err(de::Error::invalid_length(index, &self)),
            }
        }
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(N + 1, &self));
        }
        Ok(values)
    }
}

/// Index of a key among the wanted field names, compared without allocating.
struct FieldName<'n>(&'n [&'static str]);

impl<'de> DeserializeSeed<'de> for FieldName<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_identifier(self)
    }
}

impl<'de> Visitor<'de> for FieldName<'_> {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a field name")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().position(|name| *name == key))
    }
}

/// Decode a raw JSON value as `T`, or `None` when it has another shape.
fn decode<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Option<T> {
    serde_json::from_str(raw.get()).ok()
}

/// Decode an optional field, reading `null` as omitted; `None` when it has another shape.
fn optional<'a, T: Deserialize<'a>>(raw: Option<&'a RawValue>) -> Option<Option<T>> {
    match raw {
        None => Some(None),
        Some(raw) => decode(raw),
    }
}

/// Whether `input` is a JSON object. Anything else has none of the role's fields.
fn is_object(input: &str) -> bool {
    input.trim_start().starts_with('{')
}

/// Whether `input` holds only content a JSON tree accepts. Fields are otherwise skipped
/// unread, so without this an out-of-range number or a lone surrogate escape in an unknown
/// field would pass. A Managed session has already checked its snapshot; this guards
/// embedders passing their own text, and costs one more read of at most the byte limit.
fn is_valid_json(input: &str) -> bool {
    serde_json::from_str::<super::snapshot::Checked>(input).is_ok()
}

fn limit_exceeded(limit: ManagedSessionLimitKind, value: usize, max: usize) -> InputError {
    InputError::LimitExceeded { limit, value, max }
}

fn relay_input_shape_error() -> InputError {
    InputError::InvalidShape("relay input was not a JSON object with tunnel entries".into())
}

fn endpoint_input_shape_error() -> InputError {
    InputError::InvalidShape("endpoint input was not a JSON object with relays".into())
}

/// Parse and validate Relay snapshot `input`, given as the raw JSON text of that object.
pub fn parse_relay_input(
    input: &str,
    limits: &ManagedSessionLimits,
) -> Result<RelayManagedInput, InputError> {
    if !is_object(input) {
        return Err(InputError::MissingTunnels);
    }
    if !is_valid_json(input) {
        return Err(relay_input_shape_error());
    }
    let [tunnels, replacement_generation, drain] =
        fields(input, ["tunnels", "replacement_generation", "drain"], 0)
            .ok_or_else(relay_input_shape_error)?;
    let Some(tunnels) = tunnels else {
        return Err(InputError::MissingTunnels);
    };
    // Each Tunnel stays raw until the count is checked.
    let raw_tunnels: Vec<&RawValue> = decode(tunnels).ok_or_else(relay_input_shape_error)?;
    if raw_tunnels.len() > limits.max_tunnels {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::Tunnels,
            raw_tunnels.len(),
            limits.max_tunnels,
        ));
    }

    let replacement_generation = match replacement_generation {
        None => None,
        Some(value) => Some(
            decode::<String>(value)
                .as_deref()
                .and_then(RelayRuntimeGeneration::parse)
                .ok_or_else(|| {
                    InputError::InvalidShape(
                        "relay input replacement_generation was not a canonical lowercase \
                         UUIDv7"
                            .into(),
                    )
                })?,
        ),
    };

    let drain = match drain {
        None => false,
        Some(value) => decode::<bool>(value).ok_or_else(|| {
            InputError::InvalidShape("relay input drain was not a boolean".into())
        })?,
    };

    // Every tunnel must decode before any is validated, so a malformed later tunnel wins over
    // an invalid value in an earlier one.
    let raw_tunnels = raw_tunnels
        .into_iter()
        .map(RawRelayTunnel::decode)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(relay_input_shape_error)?;

    let mut tunnels = Vec::with_capacity(raw_tunnels.len());
    let mut total_public_hostnames = 0usize;
    let mut total_endpoint_identities = 0usize;
    for (index, tunnel) in raw_tunnels.into_iter().enumerate() {
        tunnels.push(parse_relay_tunnel(
            index,
            tunnel,
            limits,
            &mut total_public_hostnames,
            &mut total_endpoint_identities,
        )?);
    }

    validate_unique_tunnel_ids(&tunnels)?;
    validate_unique_public_hostnames(&tunnels)?;
    validate_unique_endpoint_identities(&tunnels)?;

    Ok(RelayManagedInput {
        tunnels,
        replacement_generation,
        drain,
    })
}

/// Parse and validate Endpoint snapshot `input`, given as the raw JSON text of that object.
pub fn parse_endpoint_input(
    input: &str,
    limits: &ManagedSessionLimits,
) -> Result<EndpointManagedInput, InputError> {
    if !is_object(input) {
        return Err(InputError::MissingRelays);
    }
    if !is_valid_json(input) {
        return Err(endpoint_input_shape_error());
    }
    let [relays] = fields(input, ["relays"], 0).ok_or_else(endpoint_input_shape_error)?;
    let Some(relays) = relays else {
        return Err(InputError::MissingRelays);
    };
    let raw_addresses: Vec<&RawValue> = decode(relays).ok_or_else(endpoint_input_shape_error)?;
    if raw_addresses.len() > limits.max_relay_addresses {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::RelayAddresses,
            raw_addresses.len(),
            limits.max_relay_addresses,
        ));
    }
    let raw_addresses = raw_addresses
        .into_iter()
        .map(decode::<String>)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(endpoint_input_shape_error)?;

    let mut relays = Vec::with_capacity(raw_addresses.len());
    for (index, address) in raw_addresses.into_iter().enumerate() {
        let parsed = RelayAddress::parse(&address).map_err(|error| {
            InputError::InvalidShape(format!("relays[{index}] is invalid: {error}"))
        })?;
        relays.push(parsed);
    }

    validate_unique_relays(&relays)?;
    Ok(EndpointManagedInput { relays })
}

fn parse_relay_tunnel(
    index: usize,
    tunnel: RawRelayTunnel,
    limits: &ManagedSessionLimits,
    total_public_hostnames: &mut usize,
    total_endpoint_identities: &mut usize,
) -> Result<RelayTunnelConfig, InputError> {
    let Some(raw_id) = tunnel.id else {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}] omitted id"
        )));
    };
    let id = TunnelId::parse(&raw_id).map_err(|error| {
        InputError::InvalidShape(format!("tunnels[{index}].id is invalid: {error}"))
    })?;

    let Some(raw_hostnames) = tunnel.hostnames else {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}] omitted hostnames"
        )));
    };
    if raw_hostnames.is_empty() {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}].hostnames must not be empty"
        )));
    }

    let Some(raw_identities) = tunnel.authorized_identities else {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}] omitted authorized_identities"
        )));
    };
    if raw_identities.is_empty() {
        return Err(InputError::InvalidShape(format!(
            "tunnels[{index}].authorized_identities must not be empty"
        )));
    }

    let http_redirect = match tunnel.http_redirect {
        // Absent keeps the behaviour from before the field existed, like the Static default.
        None => true,
        Some(value) => decode::<bool>(value).ok_or_else(|| {
            InputError::InvalidShape(format!("tunnels[{index}].http_redirect was not a boolean"))
        })?,
    };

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

    let new_public_hostnames_total = total_public_hostnames.saturating_add(raw_hostnames.len());
    if new_public_hostnames_total > limits.max_public_hostnames_total {
        return Err(limit_exceeded(
            ManagedSessionLimitKind::PublicHostnamesTotal,
            new_public_hostnames_total,
            limits.max_public_hostnames_total,
        ));
    }
    let new_endpoint_identities_total =
        total_endpoint_identities.saturating_add(raw_identities.len());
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
                "tunnels[{index}].hostnames[{position}] is invalid: {error}"
            ))
        })?;
        public_hostnames.push(parsed);
    }

    let mut authorized_endpoint_identities = Vec::with_capacity(raw_identities.len());
    for (position, identity) in raw_identities.iter().enumerate() {
        let parsed = identity.parse::<EndpointIdentity>().map_err(|error| {
            InputError::InvalidShape(format!(
                "tunnels[{index}].authorized_identities[{position}] is invalid: {error}"
            ))
        })?;
        authorized_endpoint_identities.push(parsed);
    }

    *total_public_hostnames = new_public_hostnames_total;
    *total_endpoint_identities = new_endpoint_identities_total;

    Ok(RelayTunnelConfig {
        id: Some(id),
        public_hostnames,
        authorized_endpoint_identities,
        http_redirect,
    })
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
                    "hostnames must be unique after normalization: \
                     tunnels[{index}].hostnames[{position}]"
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
                    "authorized_identities must be unique across all tunnels: \
                     tunnels[{index}].authorized_identities[{position}]"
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
mod tests {
    use serde_json::json;

    use super::{EndpointManagedInput, InputError, RelayManagedInput};
    use crate::managed_session::limits::{ManagedSessionLimitKind, ManagedSessionLimits};
    use crate::{EndpointIdentity, PublicHostname, RelayAddress, RelayTunnelConfig, TunnelId};

    const IDENTITY_A: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const IDENTITY_B: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn default_limits() -> ManagedSessionLimits {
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
                    "hostnames": ["app.example.test"],
                    "authorized_identities": [IDENTITY_A],
                    "http_redirect": true,
                },
                {
                    "id": "t2",
                    "hostnames": ["api.example.test"],
                    "authorized_identities": [IDENTITY_B],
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
            "hostnames": ["app.example.test"],
            "authorized_identities": [IDENTITY_A],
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
            assert_eq!(input.tunnels[0].http_redirect, value);
        }
        assert!(
            parse_relay_input(one_tunnel_with(None), &default_limits())
                .unwrap()
                .tunnels[0]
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
                InputError::InvalidShape("tunnels[0].http_redirect was not a boolean".into()),
                "{value}"
            );
        }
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
                    "hostnames": ["App.Example.Test."],
                    "authorized_identities": [IDENTITY_A],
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
                tunnels: vec![RelayTunnelConfig {
                    id: Some(TunnelId::parse("tunnel-a").unwrap()),
                    public_hostnames: vec![
                        PublicHostname::try_from("app.example.test").unwrap().into()
                    ],
                    authorized_endpoint_identities: vec![
                        IDENTITY_A.parse::<EndpointIdentity>().unwrap()
                    ],
                    http_redirect: true,
                }],
                replacement_generation: None,
                drain: false,
            }
        );
    }

    fn tunnel_patterns(input: &RelayManagedInput) -> Vec<Vec<String>> {
        input
            .tunnels
            .iter()
            .map(|tunnel| {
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
                    {"id": "t1", "hostnames": ["*.Preview.Example.Test.", "a.preview.example.test"], "authorized_identities": [IDENTITY_A], "http_redirect": true},
                    {"id": "t2", "hostnames": ["b.preview.example.test"], "authorized_identities": [IDENTITY_B], "http_redirect": true}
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
                    {"id": "t1", "hostnames": ["*.example.test"], "authorized_identities": [IDENTITY_A], "http_redirect": true},
                    {"id": "t2", "hostnames": ["*.EXAMPLE.test"], "authorized_identities": [IDENTITY_B], "http_redirect": true}
                ]
            }),
            &default_limits(),
        )
        .unwrap_err();
        assert_eq!(
            duplicate,
            InputError::InvalidShape(
                "hostnames must be unique after normalization: tunnels[1].hostnames[0]".to_owned()
            )
        );

        let malformed = parse_relay_input(
            json!({"tunnels": [{"id": "t1", "hostnames": ["*.test"], "authorized_identities": [IDENTITY_A], "http_redirect": true}]}),
            &default_limits(),
        )
        .unwrap_err();
        assert!(
            matches!(&malformed, InputError::InvalidShape(message) if message.contains("wildcards must cover a parent of at least two labels")),
            "{malformed:?}"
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
            "tunnels": [{"id": "t1", "hostnames": ["*.example.test", "app.example.test"], "authorized_identities": [IDENTITY_A], "http_redirect": true}]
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
                    "tunnels": [{"hostnames": ["app.example.test"], "authorized_identities": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("omitted id")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "authorized_identities": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("hostnames")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "hostnames": ["app.example.test"]}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("authorized_identities")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "hostnames": [], "authorized_identities": [IDENTITY_A], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("hostnames must not be empty")
        ));
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{"id": "t1", "hostnames": ["app.example.test"], "authorized_identities": [], "http_redirect": true}]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("authorized_identities must not be empty")
        ));
    }

    #[test]
    fn relay_input_rejects_invalid_and_duplicate_tunnel_ids() {
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "bad id",
                        "hostnames": ["app.example.test"],
                        "authorized_identities": [IDENTITY_A],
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
                            "hostnames": ["app.example.test"],
                            "authorized_identities": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "same",
                            "hostnames": ["api.example.test"],
                            "authorized_identities": [IDENTITY_B],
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
    fn relay_input_rejects_duplicate_hostnames_and_identities() {
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [
                        {
                            "id": "t1",
                            "hostnames": ["app.example.test"],
                            "authorized_identities": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "t2",
                            "hostnames": ["App.Example.Test."],
                            "authorized_identities": [IDENTITY_B],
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
                            "hostnames": ["app.example.test"],
                            "authorized_identities": [IDENTITY_A],
                            "http_redirect": true
                        },
                        {
                            "id": "t2",
                            "hostnames": ["api.example.test"],
                            "authorized_identities": [IDENTITY_A],
                            "http_redirect": true
                        }
                    ]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("authorized_identities must be unique")
        ));
    }

    #[test]
    fn relay_input_does_not_accept_singular_aliases_as_required_fields() {
        // Singular aliases are not protocol fields; omitting plurals fails closed.
        assert!(matches!(
            parse_relay_input(
                json!({
                    "tunnels": [{
                        "id": "t1",
                        "hostname": "app.example.test",
                        "authorized_identity": IDENTITY_A
                    }]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("hostnames")
        ));
    }

    #[test]
    fn relay_input_checks_collection_shape_and_count_before_entries() {
        let shape = InputError::InvalidShape(
            "relay input was not a JSON object with tunnel entries".to_owned(),
        );
        for tunnels in [json!(null), json!({}), json!("t1")] {
            assert_eq!(
                parse_relay_input(json!({"tunnels": tunnels}), &default_limits()).unwrap_err(),
                shape,
                "{tunnels}"
            );
        }
        // A malformed entry anywhere fails the whole input before any entry is validated.
        assert_eq!(
            parse_relay_input(
                json!({"tunnels": [{"hostnames": ["app.example.test"]}, 7]}),
                &default_limits()
            )
            .unwrap_err(),
            shape
        );
        // The tunnel count is checked before entry shapes, the generation and drain.
        let limits = ManagedSessionLimits {
            max_tunnels: 1,
            ..default_limits()
        };
        assert!(matches!(
            parse_relay_input(
                json!({"tunnels": [7, 8], "replacement_generation": 7, "drain": 7}),
                &limits
            )
            .unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::Tunnels,
                ..
            }
        ));
        // The generation and drain are checked before entry shapes.
        assert!(matches!(
            parse_relay_input(json!({"tunnels": [7], "drain": 7}), &default_limits()).unwrap_err(),
            InputError::InvalidShape(message) if message.contains("drain")
        ));
    }

    #[test]
    fn endpoint_input_checks_collection_shape_and_count_before_entries() {
        let shape =
            InputError::InvalidShape("endpoint input was not a JSON object with relays".to_owned());
        for relays in [json!(null), json!("a.example.test"), json!([7])] {
            assert_eq!(
                parse_endpoint_input(json!({"relays": relays}), &default_limits()).unwrap_err(),
                shape,
                "{relays}"
            );
        }
        let limits = ManagedSessionLimits {
            max_relay_addresses: 1,
            ..default_limits()
        };
        assert!(matches!(
            parse_endpoint_input(json!({"relays": [7, 8]}), &limits).unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::RelayAddresses,
                ..
            }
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
                        "hostnames": ["app.example.test", "api.example.test"],
                        "authorized_identities": [IDENTITY_A],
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
                        "hostnames": ["app.example.test"],
                        "authorized_identities": [IDENTITY_A, IDENTITY_B],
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
        let input = parse_endpoint_input(json!({"relays": []}), &default_limits()).unwrap();
        assert_eq!(input, EndpointManagedInput { relays: vec![] });
    }

    #[test]
    fn endpoint_input_parses_dns_optional_port_and_defaults_to_443() {
        let input = parse_endpoint_input(
            json!({
                "relays": ["Tunnel.Example.Test.", "other.example.test:8443"],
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
                    "relays": ["tunnel.example.test", "Tunnel.Example.Test."]
                }),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(message) if message.contains("duplicate")
        ));
        assert!(matches!(
            parse_endpoint_input(json!({"relays": ["127.0.0.1"]}), &default_limits()).unwrap_err(),
            InputError::InvalidShape(_)
        ));
        assert!(matches!(
            parse_endpoint_input(
                json!({"relays": ["https://tunnel.example.test"]}),
                &default_limits(),
            )
            .unwrap_err(),
            InputError::InvalidShape(_)
        ));
    }

    #[test]
    fn endpoint_input_does_not_accept_singular_alias_as_required_field() {
        assert_eq!(
            parse_endpoint_input(json!({"relay": "tunnel.example.test"}), &default_limits())
                .unwrap_err(),
            InputError::MissingRelays
        );
    }

    #[test]
    fn endpoint_input_rejects_relay_address_count_over_limit() {
        let limits = ManagedSessionLimits {
            max_relay_addresses: 1,
            ..default_limits()
        };
        let error = parse_endpoint_input(
            json!({
                "relays": ["a.example.test", "b.example.test"]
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

    #[test]
    fn limit_exceeded_display_includes_kind_and_counts() {
        for (limit, expected) in [
            (
                ManagedSessionLimitKind::Tunnels,
                "input tunnels limit exceeded: value=3 max=1",
            ),
            (
                ManagedSessionLimitKind::PublicHostnamesTotal,
                "input hostnames-total limit exceeded: value=3 max=1",
            ),
            (
                ManagedSessionLimitKind::PublicHostnamesPerTunnel,
                "input hostnames-per-tunnel limit exceeded: value=3 max=1",
            ),
            (
                ManagedSessionLimitKind::EndpointIdentitiesTotal,
                "input authorized-identities-total limit exceeded: value=3 max=1",
            ),
            (
                ManagedSessionLimitKind::EndpointIdentitiesPerTunnel,
                "input authorized-identities-per-tunnel limit exceeded: value=3 max=1",
            ),
            (
                ManagedSessionLimitKind::RelayAddresses,
                "input relay-addresses limit exceeded: value=3 max=1",
            ),
        ] {
            let error = InputError::LimitExceeded {
                limit,
                value: 3,
                max: 1,
            };
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn a_repeated_field_keeps_its_last_value_like_a_json_object() {
        let input = super::parse_relay_input(
            &format!(
                r#"{{"tunnels":7,"drain":7,"drain":true,"tunnels":[{{"id":"bad id","hostnames":7,"http_redirect":7,"id":"t1","hostnames":["app.example.test"],"authorized_identities":["{IDENTITY_A}"],"http_redirect":false}}]}}"#
            ),
            &default_limits(),
        )
        .unwrap();
        assert!(input.drain);
        assert_eq!(input.tunnels[0].id, Some(TunnelId::parse("t1").unwrap()));
        assert!(!input.tunnels[0].http_redirect);

        // Counts apply to the last value only.
        let limits = ManagedSessionLimits {
            max_relay_addresses: 1,
            ..default_limits()
        };
        let input = super::parse_endpoint_input(
            r#"{"relays":["a.example.test","b.example.test"],"relays":["c.example.test"]}"#,
            &limits,
        )
        .unwrap();
        assert_eq!(
            input.relays,
            [RelayAddress::parse("c.example.test").unwrap()]
        );
        assert!(matches!(
            super::parse_endpoint_input(
                r#"{"relays":[],"relays":["a.example.test","b.example.test"]}"#,
                &limits,
            )
            .unwrap_err(),
            InputError::LimitExceeded {
                limit: ManagedSessionLimitKind::RelayAddresses,
                ..
            }
        ));
    }

    #[test]
    fn input_that_is_not_an_object_omits_its_collection() {
        for input in [r#"[["a.example.test"]]"#, "[]", "null", "7", r#""relays""#] {
            assert_eq!(
                super::parse_endpoint_input(input, &default_limits()).unwrap_err(),
                InputError::MissingRelays,
                "{input}"
            );
            assert_eq!(
                super::parse_relay_input(input, &default_limits()).unwrap_err(),
                InputError::MissingTunnels,
                "{input}"
            );
        }
    }

    #[test]
    fn a_positional_tunnel_entry_reads_its_fields_in_order() {
        // serde reads a struct from an array as its fields in declaration order; a tunnel
        // entry has always accepted that form, with `http_redirect` optional.
        let input = parse_relay_input(
            json!({"tunnels": [["t1", ["app.example.test"], [IDENTITY_A]], ["t2", ["api.example.test"], [IDENTITY_B], false]]}),
            &default_limits(),
        )
        .unwrap();
        assert!(input.tunnels[0].http_redirect);
        assert!(!input.tunnels[1].http_redirect);
        let shape = InputError::InvalidShape(
            "relay input was not a JSON object with tunnel entries".to_owned(),
        );
        for tunnel in [
            json!(["t1", ["app.example.test"]]),
            json!(["t1", ["app.example.test"], [IDENTITY_A], true, 7]),
        ] {
            assert_eq!(
                parse_relay_input(json!({"tunnels": [tunnel]}), &default_limits()).unwrap_err(),
                shape,
                "{tunnel}"
            );
        }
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
                    "hostnames": (0..256).map(|host| longest_hostname(tunnel * 256 + host)).collect::<Vec<_>>(),
                    "authorized_identities": (0..64).map(|identity| format!("{:064x}", tunnel * 64 + identity)).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>();
        let input = parse_relay_input(json!({"tunnels": tunnels}), &default_limits()).unwrap();
        assert_eq!(input.tunnels.len(), 16);
        assert!(input.tunnels.iter().all(|tunnel| {
            tunnel.public_hostnames.len() == 256
                && tunnel.authorized_endpoint_identities.len() == 64
        }));

        let relays = (0..256)
            .map(|index| format!("{}:65535", longest_hostname(index)))
            .collect::<Vec<_>>();
        let input = parse_endpoint_input(json!({"relays": relays}), &default_limits()).unwrap();
        assert_eq!(input.relays.len(), 256);
    }

    #[test]
    fn public_parsers_refuse_content_a_json_tree_refuses() {
        // Before #290 these took a `Value`, which cannot hold such content.
        for unknown in [r#""\ud800""#, "1e400", r#"{"\udc00":1}"#] {
            assert_eq!(
                super::parse_relay_input(
                    &format!(r#"{{"tunnels":[],"x":{unknown}}}"#),
                    &default_limits()
                )
                .unwrap_err(),
                InputError::InvalidShape(
                    "relay input was not a JSON object with tunnel entries".to_owned()
                ),
                "{unknown}"
            );
            assert_eq!(
                super::parse_endpoint_input(
                    &format!(r#"{{"relays":[],"x":{unknown}}}"#),
                    &default_limits()
                )
                .unwrap_err(),
                InputError::InvalidShape(
                    "endpoint input was not a JSON object with relays".to_owned()
                ),
                "{unknown}"
            );
        }
    }
}
