//! Managed input that grants peers: caller keys on Tunnels, peer-only Tunnels and the directory.

use serde_json::{Value, json};

use super::tests::{IDENTITY_A, IDENTITY_B, default_limits, indexed_identity_text};
use super::{InputError, parse_endpoint_input, parse_relay_input};
use crate::managed_session::limits::{ManagedSessionLimitKind, ManagedSessionLimits};

fn tunnels(tunnels: Value) -> String {
    json!({ "tunnels": tunnels }).to_string()
}

fn keys(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(indexed_identity_text).collect()
}

fn relay_rejection(input: &str) -> String {
    match parse_relay_input(input, &default_limits()) {
        Err(InputError::InvalidShape(reason)) => reason,
        other => panic!("{input}: {other:?}"),
    }
}

fn endpoint_rejection(input: &str) -> String {
    match parse_endpoint_input(input, &default_limits()) {
        Err(InputError::InvalidShape(reason)) => reason,
        other => panic!("{input}: {other:?}"),
    }
}

#[test]
fn omitted_empty_and_listed_callers_stay_apart() {
    let input = tunnels(json!([
        {"id": "off", "visitor_hostnames": ["a.example.test"], "allow_hosts": keys(0..1)},
        {"id": "none", "visitor_hostnames": ["b.example.test"], "allow_hosts": keys(1..2), "allow_peers": []},
        {"id": "two", "allow_hosts": keys(2..3), "allow_peers": [IDENTITY_A, IDENTITY_B]},
    ]));
    let parsed = parse_relay_input(&input, &default_limits()).expect("valid");
    let callers: Vec<Option<Vec<String>>> = parsed
        .tunnels
        .iter()
        .map(|(_, callers)| {
            callers
                .as_ref()
                .map(|callers| callers.iter().map(ToString::to_string).collect())
        })
        .collect();
    assert_eq!(
        callers,
        [
            None,
            Some(vec![]),
            Some(vec![IDENTITY_A.to_owned(), IDENTITY_B.to_owned()])
        ]
    );
    assert!(parsed.tunnels[2].0.public_hostnames.is_empty());
    assert_eq!(parsed.replacement_generation, None);
    assert!(!parsed.drain);
}

#[test]
fn a_tunnel_needs_visitor_hostnames_or_a_peer_policy() {
    for (tunnel, reason) in [
        (
            json!({"id": "t1", "allow_hosts": [IDENTITY_A]}),
            "tunnels[0] needs visitor_hostnames, allow_peers or both",
        ),
        (
            json!({"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [], "visitor_hostnames": []}),
            "tunnels[0].visitor_hostnames must not be empty",
        ),
        (
            json!({"id": "t1", "allow_peers": [IDENTITY_A]}),
            "tunnels[0] omitted allow_hosts",
        ),
        (
            json!({"id": "t1", "allow_hosts": [], "allow_peers": [IDENTITY_A]}),
            "tunnels[0].allow_hosts must not be empty",
        ),
        (
            json!({"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [], "http_redirect": false}),
            "tunnels[0].http_redirect requires visitor_hostnames",
        ),
        (
            json!({"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [], "visitor_networks": []}),
            "tunnels[0].visitor_networks requires visitor_hostnames",
        ),
    ] {
        assert_eq!(relay_rejection(&tunnels(json!([tunnel]))), reason);
    }
}

#[test]
fn callers_are_canonical_keys_only_and_rejections_never_quote_them() {
    for caller in ["*", "laptop"] {
        let input = tunnels(json!([
            {"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [IDENTITY_B, caller]}
        ]));
        let reason = relay_rejection(&input);
        assert!(reason.starts_with("tunnels[0].allow_peers[1] is invalid: endpoint identity"));
        assert!(!reason.contains(caller), "{reason}");
    }
    let damaged = IDENTITY_B.replace("rw1q", "rw1p");
    let input =
        tunnels(json!([{"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [damaged]}]));
    let reason = relay_rejection(&input);
    assert!(reason.starts_with("tunnels[0].allow_peers[0] is invalid: "));
    assert!(!reason.contains(&damaged[3..]), "{reason}");
}

#[test]
fn nulls_and_wrong_types_never_read_as_omitted() {
    let tunnel = |field: &str, value: &str| {
        format!(
            r#"{{"tunnels":[{{"id":"t1","allow_hosts":["{IDENTITY_A}"],"allow_peers":[],"{field}":{value}}}]}}"#
        )
    };
    for (field, value) in [
        ("visitor_hostnames", "null"),
        ("visitor_hostnames", "\"app.example.test\""),
        ("visitor_networks", "null"),
        ("http_redirect", "null"),
    ] {
        relay_rejection(&tunnel(field, value));
    }
    for value in ["null", "{}", "\"*\"", "[null]", "[1]", "true"] {
        relay_rejection(&format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["a.example.test"],"allow_hosts":["{IDENTITY_A}"],"allow_peers":{value}}}]}}"#
        ));
    }
    for value in [
        "null",
        "[]",
        "\"home\"",
        "1",
        r#"{"home":null}"#,
        r#"{"home":["x"]}"#,
    ] {
        endpoint_rejection(&format!(
            r#"{{"routing":{{"policy":"local"}},"relays":[],"peers":{value}}}"#
        ));
    }
}

#[test]
fn a_key_calls_several_tunnels_but_hosts_one() {
    let input = tunnels(json!([
        {"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": [IDENTITY_B, IDENTITY_A]},
        {"id": "t2", "allow_hosts": [IDENTITY_B], "allow_peers": [IDENTITY_A, IDENTITY_B]},
    ]));
    parse_relay_input(&input, &default_limits()).expect("calling is not hosting");
    let input = tunnels(json!([
        {"id": "t1", "allow_hosts": [IDENTITY_A], "allow_peers": []},
        {"id": "t2", "allow_hosts": [IDENTITY_A], "allow_peers": []},
    ]));
    assert!(relay_rejection(&input).contains("allow_hosts must be unique"));
}

#[test]
fn caller_limits_count_each_tunnel_and_key_once() {
    let tunnel = |index: usize, callers: Vec<String>| json!({"id": format!("t{index}"), "allow_hosts": [indexed_identity_text(100_000 + index)], "allow_peers": callers});
    // 256 keys, each given twice.
    let twice = [keys(0..256), keys(0..256)].concat();
    let parsed = parse_relay_input(&tunnels(json!([tunnel(0, twice)])), &default_limits()).unwrap();
    assert_eq!(parsed.tunnels[0].1.as_ref().map(Vec::len), Some(256));
    assert_eq!(
        parse_relay_input(
            &tunnels(json!([tunnel(0, keys(0..257))])),
            &default_limits()
        )
        .unwrap_err(),
        InputError::LimitExceeded {
            limit: ManagedSessionLimitKind::AllowPeersPerTunnel,
            value: 257,
            max: 256,
        }
    );

    // The same 256 keys on 64 Tunnels are 16,384 grants.
    let full: Vec<Value> = (0..64).map(|index| tunnel(index, keys(0..256))).collect();
    parse_relay_input(&tunnels(json!(full)), &default_limits()).expect("at the total");
    let over: Vec<Value> = full.into_iter().chain([tunnel(64, keys(0..1))]).collect();
    let error = parse_relay_input(&tunnels(json!(over)), &default_limits()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "input allow-peers-total limit exceeded: value=16385 max=16384"
    );
}

#[test]
fn an_omitted_directory_is_an_empty_one() {
    for input in [
        r#"{"routing":{"policy":"local"},"relays":[]}"#,
        r#"{"routing":{"policy":"local"},"relays":[],"peers":{}}"#,
    ] {
        let parsed = parse_endpoint_input(input, &default_limits()).expect("valid");
        assert!(parsed.relays.is_empty());
        assert!(parsed.peers.is_empty());
    }
    let input = json!({
        "routing":{"policy":"local"},"relays": ["b.example.test:8443", "A.example.test."],
        "peers": {"home": IDENTITY_A, "nas-2": IDENTITY_B, "office": IDENTITY_A},
        "later": {"x": null},
    });
    let parsed = parse_endpoint_input(&input.to_string(), &default_limits()).expect("valid");
    let relays: Vec<_> = parsed
        .relays
        .iter()
        .map(|relay| format!("{}:{}", relay.hostname().as_str(), relay.port()))
        .collect();
    assert_eq!(relays, ["b.example.test:8443", "a.example.test:443"]);
    let mut peers: Vec<_> = parsed
        .peers
        .iter()
        .map(|(name, key)| (name.as_str(), key.to_string()))
        .collect();
    peers.sort();
    assert_eq!(
        peers,
        [
            ("home", IDENTITY_A.to_owned()),
            ("nas-2", IDENTITY_B.to_owned()),
            ("office", IDENTITY_A.to_owned()),
        ]
    );
}

#[test]
fn directory_names_are_single_lowercase_labels_given_once() {
    for name in [
        "",
        "Home",
        "home.lan",
        "-home",
        "home-",
        "ho me",
        "*",
        "rw1home",
        IDENTITY_B,
        &"a".repeat(64),
    ] {
        let reason = endpoint_rejection(
            &json!({"routing":{"policy":"local"},"relays": [], "peers": {name: IDENTITY_A}})
                .to_string(),
        );
        assert_eq!(reason, "peers[0] has an invalid name", "{name}");
    }
    let reason = endpoint_rejection(&format!(
        r#"{{"routing":{{"policy":"local"}},"relays":[],"peers":{{"home":"{IDENTITY_A}","nas":"{IDENTITY_A}","home":"{IDENTITY_A}"}}}}"#
    ));
    assert_eq!(reason, "peers[2] repeats a name");
    let reason = endpoint_rejection(
        &json!({"routing":{"policy":"local"},"relays": [], "peers": {"home": "secret-looking-value"}}).to_string(),
    );
    assert!(reason.starts_with("peers[0] is invalid: endpoint identity"));
    assert!(!reason.contains("secret"), "{reason}");
}

#[test]
fn the_directory_holds_4096_names_within_its_own_limit() {
    let directory = |count: usize| {
        let peers: serde_json::Map<String, Value> = (0..count)
            .map(|index| (format!("peer-{index}"), json!(IDENTITY_A)))
            .collect();
        json!({"routing":{"policy":"local"},"relays": [], "peers": peers}).to_string()
    };
    let parsed = parse_endpoint_input(&directory(4_096), &default_limits()).expect("at the limit");
    assert_eq!(parsed.peers.len(), 4_096);
    // Far below the byte limit, so only the count ends the session.
    let over = directory(4_097);
    assert!(over.len() < ManagedSessionLimits::default().max_snapshot_bytes / 8);
    assert_eq!(
        parse_endpoint_input(&over, &default_limits())
            .unwrap_err()
            .to_string(),
        "input peers limit exceeded: value=4097 max=4096"
    );
}
