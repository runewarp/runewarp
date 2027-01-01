//! Managed snapshot `input` parsing through the public API against the v1 wire fixtures, and the
//! hard break from the v0.3 Tunnel field names.

mod common;

use common::managed_fixture;
use runewarp::{
    EndpointManagedInput, InputError, ManagedSessionLimits, RelayAddress, RelayManagedInput,
};
use serde_json::Value;

const A: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
const B: &str = "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";
const C: &str = "rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw";
const H: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

fn fixture_input(name: &str) -> Value {
    let mut snapshot: Value = serde_json::from_str(&managed_fixture(name)).unwrap();
    snapshot["input"].take()
}

fn limits() -> ManagedSessionLimits {
    ManagedSessionLimits::default()
}

fn parse_relay_input(input: Value) -> Result<RelayManagedInput, InputError> {
    runewarp::parse_relay_input(&input.to_string(), &limits())
}

fn parse_endpoint_input(input: Value) -> Result<EndpointManagedInput, InputError> {
    runewarp::parse_endpoint_input(&input.to_string(), &limits())
}

fn strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

fn relay_strings(relays: &[RelayAddress]) -> Vec<String> {
    relays
        .iter()
        .map(|relay| format!("{}:{}", relay.hostname().as_str(), relay.port()))
        .collect()
}

#[test]
fn relay_snapshot_fixture_parses_visitor_peer_and_mixed_tunnels() {
    let input = parse_relay_input(fixture_input("relay-snapshot.json")).unwrap();
    let tunnels: Vec<_> = input
        .tunnels
        .iter()
        .map(|(tunnel, callers)| {
            (
                tunnel.id.as_ref().unwrap().to_string(),
                strings(&tunnel.public_hostnames),
                strings(&tunnel.authorized_endpoint_identities),
                callers.as_deref().map(strings),
                tunnel.http_redirect,
            )
        })
        .collect();
    let owned = |values: &[&str]| values.iter().map(|value| (*value).to_owned()).collect();
    assert_eq!(
        tunnels,
        [
            (
                "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                owned(&["app.example.com", "*.api.example.com"]),
                owned(&[A, B]),
                None,
                true,
            ),
            (
                "tun-home".to_owned(),
                owned(&["home.example.com"]),
                owned(&[C]),
                Some(owned(&[H, A])),
                false,
            ),
            (
                "tun-laptop".to_owned(),
                Vec::new(),
                owned(&[H]),
                Some(Vec::new()),
                true,
            ),
        ]
    );
    assert_eq!(
        input.tunnels[1].0.visitor_networks,
        Some(vec![
            "203.0.113.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ])
    );
    assert_eq!(
        input.replacement_generation.map(|g| g.to_string()),
        Some("01928f3e-9c1d-7fed-9cba-9876543210fe".to_owned())
    );
    assert!(!input.drain);
    assert_eq!(input.change_seq, Some(42));
}

#[test]
fn relay_snapshot_with_v0_3_tunnel_field_names_is_rejected() {
    for (new, old) in [
        ("visitor_hostnames", "hostnames"),
        ("allow_hosts", "authorized_identities"),
    ] {
        let mut input = fixture_input("relay-snapshot.json");
        let tunnel = input["tunnels"][0].as_object_mut().unwrap();
        let value = tunnel.remove(new).unwrap();
        tunnel.insert(old.to_owned(), value);
        assert!(
            parse_relay_input(input).is_err(),
            "{old} must not stand in for {new}"
        );
    }
}

#[test]
fn relay_drain_and_empty_fixtures_parse() {
    let drain = parse_relay_input(fixture_input("relay-snapshot-drain.json")).unwrap();
    assert_eq!(drain.tunnels.len(), 1);
    assert!(drain.drain);
    assert_eq!(drain.change_seq, Some(43));
    let empty = parse_relay_input(fixture_input("relay-snapshot-empty.json")).unwrap();
    assert!(empty.tunnels.is_empty());
    assert!(!empty.drain);
    assert_eq!(empty.change_seq, Some(41));
}

#[test]
fn endpoint_snapshot_fixture_keeps_relay_order_and_parses_the_directory() {
    let input = parse_endpoint_input(fixture_input("endpoint-snapshot.json")).unwrap();
    assert_eq!(
        relay_strings(&input.relays),
        [
            "relay-b.example.com:8443",
            "relay-a.example.com:443",
            "relay-c.example.com:443",
        ]
    );
    let runewarp::EndpointRouting::AssignmentOnly(rows) = input.routing else {
        panic!("expected assignments")
    };
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].hostname.to_string(), "app.example.com");
    assert_eq!(rows[0].service, "web");
    assert_eq!(
        rows[0].certificate_source,
        runewarp::CertificateSource::Provider {
            wildcard: "*.example.com".parse().unwrap()
        }
    );
    assert_eq!(rows[1].hostname.to_string(), "*.preview.example.com");
    assert_eq!(
        rows[1].certificate_source,
        runewarp::CertificateSource::Supplied
    );
    assert_eq!(
        rows[2].certificate_source,
        runewarp::CertificateSource::Supplied
    );
    assert_eq!(rows[2].hostname.to_string(), "api.example.com");
    assert_eq!(rows[2].service, "api");
    assert_eq!(
        rows[3].certificate_source,
        runewarp::CertificateSource::Acme
    );
    let mut peers: Vec<_> = input
        .peers
        .iter()
        .map(|(name, key)| (name.clone(), key.to_string()))
        .collect();
    peers.sort();
    assert_eq!(
        peers,
        [
            ("also-home".to_owned(), C.to_owned()),
            ("home".to_owned(), C.to_owned()),
            ("nas-2".to_owned(), A.to_owned()),
        ]
    );
}

#[test]
fn endpoint_empty_snapshot_fixture_parses_an_empty_assignment_and_directory() {
    let input = parse_endpoint_input(fixture_input("endpoint-snapshot-empty.json")).unwrap();
    assert!(input.relays.is_empty());
    assert!(input.peers.is_empty());
}

#[test]
fn endpoint_requires_explicit_routing_even_without_names() {
    for input in [
        serde_json::json!({"relays":[]}),
        serde_json::json!({"relays":[],"routing":null}),
        serde_json::json!({"relays":[],"routing":{"policy":"assignment_only"}}),
        serde_json::json!({"relays":[],"routing":{"policy":"local","assignments":[{}]}}),
    ] {
        assert!(parse_endpoint_input(input).is_err());
    }
}

#[test]
fn endpoint_rejects_ambiguous_or_invalid_assignments() {
    use serde_json::json;
    let row = |name: &str| json!({"hostname":name,"service":"web","certificate_source":"supplied"});
    let snapshot = |rows: Value| json!({"relays":[],"routing":{"policy":"assignment_only","assignments":rows}});
    for rows in [
        json!([row("A.example.com."), row("a.example.com")]),
        json!([row("*.example.com"), row("*.EXAMPLE.com.")]),
        json!([row("*.example.com"), row("a.example.com")]),
        json!([row("a.example.com"), row("*.example.com")]),
        json!([row("**.example.com")]),
        json!([row("*.com")]),
        json!([row("*")]),
        json!([row("127.0.0.1")]),
        json!([["app.example.com", "web", "supplied"]]),
    ] {
        assert!(
            parse_endpoint_input(snapshot(rows.clone())).is_err(),
            "{rows}"
        );
    }
    for (key, bad) in [
        ("service", json!("Bad Name")),
        ("certificate_source", json!("unknown")),
        ("certificate_source", json!("provider")),
        ("provider_wildcard", Value::Null),
        ("provider_wildcard", json!("*.example.com")),
    ] {
        let mut assignment = row("app.example.com");
        assignment[key] = bad;
        assert!(parse_endpoint_input(snapshot(json!([assignment]))).is_err());
    }
    for (name, pattern) in [
        ("app.example.com", "app.example.com"),
        ("example.com", "*.example.com"),
        ("a.b.example.com", "*.example.com"),
        ("*.example.com", "*.example.com"),
    ] {
        let mut assignment = row(name);
        assignment["certificate_source"] = json!("provider");
        assignment["provider_wildcard"] = json!(pattern);
        assert!(parse_endpoint_input(snapshot(json!([assignment]))).is_err());
    }
    let mut wildcard = row("*.example.com");
    wildcard["certificate_source"] = json!("acme");
    assert!(parse_endpoint_input(snapshot(json!([wildcard]))).is_err());
    assert!(
        parse_endpoint_input(snapshot(json!([
            row("*.example.com"),
            row("example.com"),
            row("a.b.example.com")
        ])))
        .is_ok()
    );
}
