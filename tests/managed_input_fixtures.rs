//! Managed snapshot `input` parsing against the v0.3 wire fixtures, and the hard break from the
//! v0.2 field names.

mod common;

use common::managed_fixture;
use runewarp::{
    EndpointManagedInput, InputError, ManagedSessionLimits, RelayAddress, RelayManagedInput,
    RelayTunnelConfig,
};
use serde_json::{Value, json};

const IDENTITY_A: &str = "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fixture_input(name: &str) -> Value {
    let mut snapshot: Value = serde_json::from_str(&managed_fixture(name)).unwrap();
    snapshot["input"].take()
}

fn limits() -> ManagedSessionLimits {
    ManagedSessionLimits::default()
}

fn parse_relay_input(
    input: Value,
    limits: &ManagedSessionLimits,
) -> Result<RelayManagedInput, InputError> {
    runewarp::parse_relay_input(&input.to_string(), limits)
}

fn parse_endpoint_input(
    input: Value,
    limits: &ManagedSessionLimits,
) -> Result<EndpointManagedInput, InputError> {
    runewarp::parse_endpoint_input(&input.to_string(), limits)
}

/// `(id, hostnames, identities)` of each parsed tunnel, as strings.
fn tunnel_strings(tunnels: &[RelayTunnelConfig]) -> Vec<(String, Vec<String>, Vec<String>)> {
    tunnels
        .iter()
        .map(|tunnel| {
            (
                tunnel.id.as_ref().unwrap().to_string(),
                tunnel
                    .public_hostnames
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                tunnel
                    .authorized_endpoint_identities
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            )
        })
        .collect()
}

fn relay_strings(relays: &[RelayAddress]) -> Vec<String> {
    relays
        .iter()
        .map(|relay| format!("{}:{}", relay.hostname().as_str(), relay.port()))
        .collect()
}

#[test]
fn relay_snapshot_fixture_parses_hostnames_authorized_identities_and_http_redirect() {
    let input = parse_relay_input(fixture_input("relay-snapshot.json"), &limits()).unwrap();
    assert_eq!(
        tunnel_strings(&input.tunnels),
        [
            (
                "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                vec!["app.example.com".to_owned(), "api.example.com".to_owned()],
                vec![
                    "rwid_4f7b6f7a9b0f0d2b91e92c8a5df6a44e0123456789abcdef0123456789abcdef"
                        .to_owned(),
                    "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_owned(),
                ],
            ),
            (
                "tun-admin".to_owned(),
                vec!["admin.example.com".to_owned()],
                vec![
                    "rwid_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                        .to_owned()
                ],
            ),
        ]
    );
    assert_eq!(
        input
            .replacement_generation
            .map(|generation| generation.to_string()),
        Some("01928f3e-9c1d-7fed-9cba-9876543210fe".to_owned())
    );
    assert_eq!(
        input
            .tunnels
            .iter()
            .map(|tunnel| tunnel.http_redirect)
            .collect::<Vec<_>>(),
        [true, false]
    );
    assert_eq!(
        input
            .tunnels
            .iter()
            .map(|tunnel| tunnel.visitor_networks.clone())
            .collect::<Vec<_>>(),
        [
            None,
            Some(vec![
                "203.0.113.0/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ]),
        ]
    );
    assert!(!input.drain);
}

#[test]
fn relay_drain_snapshot_fixture_parses_empty_tunnels_and_drain() {
    let input = parse_relay_input(fixture_input("relay-snapshot-drain.json"), &limits()).unwrap();
    assert!(input.tunnels.is_empty());
    assert_eq!(input.replacement_generation, None);
    assert!(input.drain);
}

#[test]
fn endpoint_snapshot_fixture_parses_relays_with_default_and_explicit_ports() {
    let input = parse_endpoint_input(fixture_input("endpoint-snapshot.json"), &limits()).unwrap();
    assert_eq!(
        relay_strings(&input.relays),
        [
            "relay-a.example.com:443",
            "relay-b.example.com:8443",
            "relay-c.example.com:443",
        ]
    );
}

#[test]
fn endpoint_empty_snapshot_fixture_parses_an_empty_assignment() {
    let input =
        parse_endpoint_input(fixture_input("endpoint-snapshot-empty.json"), &limits()).unwrap();
    assert!(input.relays.is_empty());
}

#[test]
fn relay_input_with_only_v02_names_fails_as_missing_hostnames_or_authorized_identities() {
    let error = parse_relay_input(
        json!({"tunnels": [{
            "id": "t1",
            "public_hostnames": ["app.example.test"],
            "authorized_identities": [IDENTITY_A],
            "http_redirect": true,
        }]}),
        &limits(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        InputError::InvalidShape("tunnels[0] omitted hostnames".to_owned())
    );

    let error = parse_relay_input(
        json!({"tunnels": [{
            "id": "t1",
            "hostnames": ["app.example.test"],
            "client_identities": [IDENTITY_A],
            "http_redirect": true,
        }]}),
        &limits(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        InputError::InvalidShape("tunnels[0] omitted authorized_identities".to_owned())
    );
}

#[test]
fn relay_input_ignores_v02_names_next_to_v03_names() {
    let input = parse_relay_input(
        json!({"tunnels": [{
            "id": "t1",
            "hostnames": ["app.example.test"],
            "authorized_identities": [IDENTITY_A],
            "http_redirect": true,
            "public_hostnames": ["not a hostname"],
            "client_identities": ["not an identity"],
        }]}),
        &limits(),
    )
    .unwrap();
    assert_eq!(
        tunnel_strings(&input.tunnels),
        [(
            "t1".to_owned(),
            vec!["app.example.test".to_owned()],
            vec![IDENTITY_A.to_owned()],
        )]
    );
}

#[test]
fn endpoint_input_with_only_server_addresses_fails_as_missing_relays() {
    let error = parse_endpoint_input(
        json!({"server_addresses": ["relay-a.example.com"]}),
        &limits(),
    )
    .unwrap_err();
    assert_eq!(error, InputError::MissingRelays);
    assert_eq!(error.to_string(), "endpoint input omitted relays");
}

#[test]
fn endpoint_input_ignores_server_addresses_next_to_relays() {
    let input = parse_endpoint_input(
        json!({
            "relays": ["relay-a.example.com"],
            "server_addresses": ["127.0.0.1", "https://ignored.example.com"],
        }),
        &limits(),
    )
    .unwrap();
    assert_eq!(relay_strings(&input.relays), ["relay-a.example.com:443"]);
}
