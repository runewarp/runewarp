//! Managed snapshot `input` parsing against the v0.4 wire fixtures, and the hard break from the
//! v0.3 Tunnel field names.

mod common;

use common::managed_fixture;
use runewarp::{
    EndpointManagedInput, InputError, ManagedSessionLimits, RelayAddress, RelayManagedInput,
    RelayTunnelConfig, VisitorProtocols,
};
use serde_json::Value;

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
fn relay_snapshot_fixture_parses_visitor_hostnames_allow_hosts_and_http_redirect() {
    let input = parse_relay_input(fixture_input("relay-snapshot.json"), &limits()).unwrap();
    assert_eq!(
        tunnel_strings(&input.tunnels),
        [
            (
                "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                vec!["app.example.com".to_owned(), "api.example.com".to_owned()],
                vec![
                    "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a".to_owned(),
                    "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e".to_owned(),
                ],
            ),
            (
                "tun-admin".to_owned(),
                vec!["admin.example.com".to_owned()],
                vec!["rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw".to_owned()],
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
    assert_eq!(
        input
            .tunnels
            .iter()
            .map(|tunnel| tunnel.visitor_protocols)
            .collect::<Vec<_>>(),
        [VisitorProtocols::Tls, VisitorProtocols::TlsAndQuic]
    );
    assert!(!input.drain);
}

/// The relay snapshot fixture with one Tunnel field renamed back to its v0.3 spelling.
fn relay_input_with_v0_3_field(new: &str, old: &str) -> Value {
    let mut input = fixture_input("relay-snapshot.json");
    for tunnel in input["tunnels"].as_array_mut().unwrap() {
        let tunnel = tunnel.as_object_mut().unwrap();
        let value = tunnel.remove(new).unwrap();
        tunnel.insert(old.to_owned(), value);
    }
    input
}

#[test]
fn relay_snapshot_with_v0_3_tunnel_field_names_is_rejected_by_field_path() {
    for (new, old) in [
        ("visitor_hostnames", "hostnames"),
        ("allow_hosts", "authorized_identities"),
    ] {
        assert_eq!(
            parse_relay_input(relay_input_with_v0_3_field(new, old), &limits()).unwrap_err(),
            InputError::InvalidShape(format!("tunnels[0] omitted {new}")),
        );
    }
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
