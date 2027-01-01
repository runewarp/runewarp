//! Every message of the contract as JSON files, against the code that reads and writes them.
//!
//! The files are written by hand from the contract, so a change to what Core accepts or sends
//! shows up here. They stay test inputs until the contract is published.

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::super::input::{
    EndpointManagedInput, RelayManagedInput, parse_endpoint_input, parse_relay_input,
};
use super::super::snapshot::parse_snapshot_event;
use super::super::state::{HostedServicesState, ManagedStateDocument};
use super::super::*;
use super::tests::Fixture;
use crate::endpoint::connect::CallRelays;
use crate::endpoint::links::reported_relays;
use crate::relay::authorization::PeerPolicy;
use crate::tunnel::{Availability, RelayRuntimeGeneration};
use crate::{RelayAddress, RelayTunnelConfig};

const A: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
const B: &str = "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";
const C: &str = "rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw";
const H: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

/// The text of `name` in `fixtures/`.
pub(crate) fn text(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v1-managed")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub(crate) fn json(name: &str) -> Value {
    serde_json::from_str(&text(name)).expect(name)
}

/// The `input` of each case, as written: parsing the file first would hide a repeated name.
fn rejected(name: &str) -> Vec<(String, String)> {
    let cases: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_str(&text(name)).expect(name);
    cases
        .into_iter()
        .map(|(case, input)| (case, input.get().to_owned()))
        .collect()
}

/// Read a whole snapshot event the way a session does.
fn read<T>(
    name: &str,
    parse: fn(&str, &ManagedSessionLimits) -> Result<T, InputError>,
) -> (String, T) {
    let limits = ManagedSessionLimits::default();
    let text = text(name);
    let envelope = parse_snapshot_event(Some("snapshot"), &text, &limits).expect(name);
    let input = parse(envelope.input.get(), &limits).expect(name);
    (envelope.revision, input)
}

/// Write a whole state document the way a session does.
fn written(
    revision: &str,
    fields: StateFields,
    services: Option<HostedServicesState<'_>>,
) -> Value {
    let document = ManagedStateDocument {
        revision,
        fields: &fields,
        completed_change_seq: None,
        services,
    };
    let text = serde_json::to_string(&document).expect("document");
    assert!(text.starts_with(r#"{"revision":"#), "{text}");
    serde_json::from_str(&text).expect("JSON")
}

fn relay(name: &str) -> RelayAddress {
    RelayAddress::parse(name).expect("address")
}

fn generation(text: &str) -> RelayRuntimeGeneration {
    RelayRuntimeGeneration::parse(text).expect("generation")
}

fn strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

#[test]
fn relay_snapshots_say_whom_each_tunnel_hosts_and_admits() {
    type Row<'a> = (
        &'a str,
        &'a [&'a str],
        &'a [&'a str],
        Option<&'a [&'a str]>,
        bool,
        Option<&'a [&'a str]>,
    );
    fn rows(tunnels: &[(RelayTunnelConfig, PeerPolicy)], expected: &[Row<'_>]) {
        assert_eq!(tunnels.len(), expected.len());
        for ((tunnel, callers), (id, hostnames, hosts, peers, redirect, networks)) in
            tunnels.iter().zip(expected)
        {
            assert_eq!(tunnel.id.as_ref().expect("ID").to_string(), *id);
            assert_eq!(strings(&tunnel.public_hostnames), *hostnames, "{id}");
            assert_eq!(
                strings(&tunnel.authorized_endpoint_identities),
                *hosts,
                "{id}"
            );
            let callers = callers.as_deref().map(strings);
            let expected = peers.map(|peers| peers.iter().map(ToString::to_string).collect());
            assert_eq!(callers, expected, "{id}");
            assert_eq!(tunnel.http_redirect, *redirect, "{id}");
            let networks = networks.map(|networks| {
                let parse = |network: &&str| network.parse().expect("network");
                networks.iter().map(parse).collect::<Vec<_>>()
            });
            assert_eq!(tunnel.visitor_networks, networks, "{id}");
        }
    }
    let (revision, input) = read("relay-snapshot.json", parse_relay_input);
    assert_eq!(revision, "rly-42");
    rows(
        &input.tunnels,
        &[
            (
                "550e8400-e29b-41d4-a716-446655440000",
                &["app.example.com", "*.api.example.com"],
                &[A, B],
                None,
                true,
                None,
            ),
            (
                "tun-home",
                &["home.example.com"],
                &[C],
                Some(&[H, A]),
                false,
                Some(&["203.0.113.0/24", "2001:db8::/32"]),
            ),
            ("tun-laptop", &[], &[H], Some(&[]), true, None),
        ],
    );
    assert_eq!(
        input.replacement_generation.map(|next| next.to_string()),
        Some("01928f3e-9c1d-7fed-9cba-9876543210fe".to_owned())
    );
    assert!(!input.drain);
    assert_eq!(input.change_seq, Some(42));

    let (revision, input) = read("relay-snapshot-empty.json", parse_relay_input);
    assert_eq!(revision, "rly-41");
    assert_eq!(
        input,
        RelayManagedInput {
            tunnels: Vec::new(),
            replacement_generation: None,
            drain: false,
            change_seq: Some(41),
        }
    );

    let (revision, input) = read("relay-snapshot-drain.json", parse_relay_input);
    assert_eq!(revision, "rly-43");
    assert!(input.drain);
    assert_eq!(input.change_seq, Some(43));
    rows(
        &input.tunnels,
        &[("tun-home", &[], &[C], Some(&[H]), true, None)],
    );
}

#[test]
fn endpoint_snapshots_keep_the_order_of_relays_and_name_peers() {
    let (revision, input) = read("endpoint-snapshot.json", parse_endpoint_input);
    assert_eq!(revision, "ep-7");
    assert_eq!(
        input.relays,
        [
            relay("relay-b.example.com:8443"),
            relay("relay-a.example.com:443"),
            relay("relay-c.example.com:443"),
        ]
    );
    let mut peers = input.peers;
    peers.sort_by(|(left, _), (right, _)| left.cmp(right));
    let key = |name: &str, key: &str| (name.to_owned(), key.parse().expect("key"));
    // Two names for one key are fine.
    assert_eq!(
        peers,
        [key("also-home", C), key("home", C), key("nas-2", A)]
    );

    let (revision, input) = read("endpoint-snapshot-empty.json", parse_endpoint_input);
    assert_eq!(revision, "ep-8");
    assert_eq!(
        input,
        EndpointManagedInput {
            routing: crate::EndpointRouting::Local,
            relays: Vec::new(),
            peers: Vec::new(),
        }
    );
}

#[test]
fn rejected_inputs_fail_by_shape_and_quote_no_key() {
    fn check<T: std::fmt::Debug>(
        name: &str,
        parse: fn(&str, &ManagedSessionLimits) -> Result<T, InputError>,
    ) {
        for (case, input) in rejected(name) {
            let error = parse(&input, &ManagedSessionLimits::default()).expect_err(&case);
            assert!(
                !matches!(error, InputError::LimitExceeded { .. }),
                "{case}: {error}"
            );
            let error = error.to_string();
            for key in [A, B] {
                assert!(!error.contains(&key[3..]), "{case}: {error}");
            }
        }
    }
    check("relay-inputs-rejected.json", parse_relay_input);
    check("endpoint-inputs-rejected.json", parse_endpoint_input);
}

#[test]
fn endpoint_state_lists_each_role_of_each_address() {
    let assigned = [
        relay("relay-b.example.com:8443"),
        relay("relay-a.example.com"),
        relay("relay-c.example.com"),
    ];
    let hosts = |visitor, peer| Availability { visitor, peer };
    let [old, new] = [
        generation("01928f3e-7b6a-7c3d-8e4f-0123456789ab"),
        generation("01928f3e-9c1d-7fed-9cba-9876543210fe"),
    ];
    let other = generation("01928f3e-a000-7000-8000-000000000001");
    let retired = relay("relay-gone.example.com");
    // Out of order, with one connection seen twice and one at an address that is gone.
    let joined = [
        (&assigned[1], new, hosts(false, true)),
        (&assigned[1], old, hosts(true, false)),
        (&assigned[1], new, hosts(false, true)),
        (&assigned[0], other, hosts(false, false)),
        (&retired, other, hosts(true, true)),
    ];
    let relays = reported_relays(&assigned, joined.into_iter());
    let names = vec!["api".to_owned(), "web".to_owned()];
    assert_eq!(
        written(
            "ep-7",
            vec![("relays", relays)],
            Some(HostedServicesState {
                seq: 1,
                names: &names,
            }),
        ),
        json("endpoint-state.json")
    );
    let relays = reported_relays(&[], std::iter::empty());
    assert_eq!(
        written(
            "ep-8",
            vec![("relays", relays)],
            Some(HostedServicesState { seq: 1, names: &[] }),
        ),
        json("endpoint-state-empty.json")
    );
}

#[tokio::test]
async fn a_one_shot_reports_all_addresses_and_only_its_current_connection() {
    let assigned = vec![
        relay("relay-b.example.com:8443"),
        relay("relay-a.example.com"),
        relay("relay-c.example.com"),
    ];
    let relays = CallRelays::new(assigned.clone());
    let second = generation("01928f3e-9c1d-7fed-9cba-9876543210fe");
    relays.set_current(Some((
        assigned[0].clone(),
        generation("01928f3e-7b6a-7c3d-8e4f-0123456789ab"),
    )));
    relays.set_current(Some((assigned[1].clone(), second)));
    let one_shot = written("ep-7", relays.fields().await, None);
    let expected = json("endpoint-state-one-shot.json");
    assert!(
        expected.get("services").is_none(),
        "one-shot fixture must omit services"
    );
    assert!(
        one_shot.get("services").is_none(),
        "caller state document must omit services"
    );
    assert_eq!(one_shot, expected);
}

/// Reads inputs with a role's parser and applies them all.
struct Relays;
struct Endpoints;

impl RoleAdapter for Relays {
    type Input = RelayManagedInput;

    fn parse_input(input: &str, limits: &ManagedSessionLimits) -> Result<Self::Input, InputError> {
        parse_relay_input(input, limits)
    }

    fn input_change_seq(input: &Self::Input) -> Option<u64> {
        input.change_seq
    }

    async fn apply(&mut self, _: Self::Input) -> Result<(), ApplyError> {
        Ok(())
    }
}

impl RoleAdapter for Endpoints {
    type Input = EndpointManagedInput;

    fn parse_input(input: &str, limits: &ManagedSessionLimits) -> Result<Self::Input, InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, _: Self::Input) -> Result<(), ApplyError> {
        Ok(())
    }
}

/// A session of either role against a Control that serves inputs.
struct Running {
    control: Fixture,
    events: mpsc::UnboundedReceiver<ManagedSessionEvent>,
    _stop: oneshot::Sender<()>,
}

impl Running {
    async fn start<A: RoleAdapter + 'static>(
        role: ManagedSessionRole,
        mut adapter: A,
        input: &str,
    ) -> Self {
        let control = Fixture::speaking().await;
        control.publish(input);
        let mut session = control.session(role);
        let (event, events) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let record = |next| {
                let _ = event.send(next);
                std::future::ready(())
            };
            let _ = session.run(&mut adapter, record, stopped).await;
        });
        Self {
            control,
            events,
            _stop: stop,
        }
    }

    /// What became of the latest input: applied, rejected or the end of the session.
    async fn outcome(&mut self) -> ManagedSessionEvent {
        loop {
            let event =
                tokio::time::timeout(std::time::Duration::from_secs(10), self.events.recv())
                    .await
                    .expect("an outcome")
                    .expect("session runs");
            match event {
                ManagedSessionEvent::Snapshot { .. } | ManagedSessionEvent::Applying { .. } => {}
                event => return event,
            }
        }
    }

    async fn publish(&mut self, input: &str) -> (String, ManagedSessionEvent) {
        let revision = self.control.publish(input);
        (revision, self.outcome().await)
    }
}

fn snapshot_input(name: &str) -> String {
    serde_json::to_string_pretty(&json(name)["input"]).expect("JSON")
}

#[tokio::test]
async fn a_rejected_input_leaves_its_session_open_for_the_next() {
    async fn check<A: RoleAdapter + 'static>(
        role: ManagedSessionRole,
        adapter: A,
        good: [&str; 2],
        bad: &str,
    ) {
        let good = good.map(snapshot_input);
        let mut running = Running::start(role, adapter, &good[0]).await;
        assert!(matches!(
            running.outcome().await,
            ManagedSessionEvent::Applied { .. }
        ));
        for (case, input) in rejected(bad) {
            let (revision, outcome) = running.publish(&input).await;
            assert_eq!(
                outcome,
                ManagedSessionEvent::Rejected { revision },
                "{case}"
            );
        }
        let (revision, outcome) = running.publish(&good[1]).await;
        assert_eq!(outcome, ManagedSessionEvent::Applied { revision });
        let states = running.control.states();
        assert!(states.iter().all(|state| state.connection == 0));
    }
    check(
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        Relays,
        ["relay-snapshot.json", "relay-snapshot-drain.json"],
        "relay-inputs-rejected.json",
    )
    .await;
    check(
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        Endpoints,
        ["endpoint-snapshot.json", "endpoint-snapshot-empty.json"],
        "endpoint-inputs-rejected.json",
    )
    .await;
}

/// `count` names of the longest kind, for one key.
fn directory(count: usize) -> Value {
    let names = (0..count).map(|index| (format!("{index:0>63}"), json!(A)));
    json!({"routing":{"policy":"local"},"relays": [], "peers": names.collect::<serde_json::Map<_, _>>()})
}

#[tokio::test]
async fn each_endpoint_limit_ends_the_session_alone() {
    const LINE: usize = 4 * 1024;
    const SNAPSHOT: usize = 4 * 1024 * 1024;
    let spread = |value: &Value| serde_json::to_string_pretty(value).expect("JSON");
    // Each row fits a data line, but the complete document needs multiline framing.
    let assigned = |count: usize| {
        let rows: Vec<_> = (0..count)
            .map(|i| {
                json!({
                    "hostname": format!("app-{i}.example.com"), "service":"web",
                    "certificate_source":"provider", "provider_wildcard":"*.example.com"
                })
            })
            .collect();
        let mut input = directory(4_096);
        input["routing"] = json!({"policy":"assignment_only","assignments":rows});
        input["relays"] = json!(
            (0..256)
                .map(|i| format!("r{i}.example.com"))
                .collect::<Vec<_>>()
        );
        spread(&input)
    };
    let full = assigned(256);
    assert!(full.len() < SNAPSHOT && full.lines().all(|line| line.len() < LINE));
    let mut running = Running::start(
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        Endpoints,
        &full,
    )
    .await;
    assert!(matches!(
        running.outcome().await,
        ManagedSessionEvent::Applied { .. }
    ));

    let one_more = spread(&directory(4_097));
    assert!(one_more.len() < SNAPSHOT);
    // Few names, on one line that is too long.
    let one_line = directory(32).to_string();
    assert!(one_line.len() > LINE && one_line.len() < 2 * LINE);
    // One name, in a snapshot that is too large.
    let padding = format!("{}\n", " ".repeat(LINE / 2)).repeat(2 * SNAPSHOT / LINE + 1);
    let padded = format!("{padding}{}", spread(&directory(1)));
    for (case, input) in [
        ("names", one_more),
        ("assignments", assigned(257)),
        ("a line", one_line),
        ("the snapshot", padded),
    ] {
        let (_, outcome) = running.publish(&input).await;
        assert!(
            matches!(outcome, ManagedSessionEvent::Reconnecting { .. }),
            "{case}: {outcome:?}"
        );
        // Control mends its input before the session comes back.
        running.control.publish(&spread(&directory(1)));
        loop {
            match running.outcome().await {
                ManagedSessionEvent::Applied { .. } => break,
                ManagedSessionEvent::Reconnecting { .. } => {}
                other => panic!("{case}: {other:?}"),
            }
        }
    }
}

#[test]
fn a_relay_input_at_every_caller_limit_fits_in_one_snapshot() {
    let key = |index: usize| {
        let mut fingerprint = [0_u8; 32];
        fingerprint[24..].copy_from_slice(&(index as u64).to_be_bytes());
        bech32::encode_lower::<bech32::Bech32m>(bech32::Hrp::parse_unchecked("rw"), &fingerprint)
            .expect("key")
    };
    // As many Tunnels, hosts and hostnames as fit, each as long as it gets, and every caller.
    let label = "h".repeat(63);
    let tunnels: Vec<Value> = (0..4_096)
        .map(|index| {
            let callers: Vec<String> = match index {
                0..64 => (0..256).map(key).collect(),
                _ => Vec::new(),
            };
            json!({
                "id": format!("{index:0>128}"),
                "visitor_hostnames": [format!("{label}.{label}.{label}.{index:0>61}")],
                "allow_hosts": [key(100_000 + index)],
                "allow_peers": callers,
            })
        })
        .collect();
    let limits = ManagedSessionLimits::default();
    let snapshot = json!({"revision": "r".repeat(128), "input": {"tunnels": tunnels}});
    for text in [
        snapshot.to_string(),
        serde_json::to_string_pretty(&snapshot).expect("JSON"),
    ] {
        let envelope = parse_snapshot_event(Some("snapshot"), &text, &limits).expect("fits");
        let input = parse_relay_input(envelope.input.get(), &limits).expect("valid");
        assert_eq!(input.tunnels.len(), 4_096);
    }
}
