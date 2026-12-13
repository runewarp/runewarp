//! Explicit caller keys per Tunnel, beside the keys that host it, in both modes.

use super::{
    AuthorizationSnapshot, MAX_CALLERS_PER_RELAY, MAX_CALLERS_PER_TUNNEL, PeerPolicy,
    RelayAuthorization,
};
use crate::quic::EndpointIdentityAdmission as _;
use crate::tunnel::Availability;
use crate::{
    EndpointIdentity, PublicHostname, PublicHostnamePattern, RelayHostname, RelayTunnelConfig,
    TunnelId,
};

const BOTH_MODES: [bool; 2] = [false, true];

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from("tunnel.example.test").expect("valid hostname")
}

fn key(seed: usize) -> EndpointIdentity {
    EndpointIdentity::from_subject_public_key_info(&seed.to_be_bytes())
}

fn tunnel(
    managed: bool,
    index: usize,
    visitor: bool,
    hosts: &[EndpointIdentity],
) -> RelayTunnelConfig {
    RelayTunnelConfig {
        id: managed.then(|| TunnelId::parse(format!("tunnel-{index}")).expect("valid ID")),
        public_hostnames: visitor
            .then(|| {
                PublicHostnamePattern::try_from(format!("app{index}.example.test").as_str())
                    .expect("valid hostname")
            })
            .into_iter()
            .collect(),
        authorized_endpoint_identities: hosts.to_vec(),
        http_redirect: true,
        visitor_networks: None,
    }
}

fn build(tunnels: &[(RelayTunnelConfig, PeerPolicy)]) -> std::io::Result<AuthorizationSnapshot> {
    AuthorizationSnapshot::try_from_shared_tunnels(&relay_hostname(), tunnels)
}

#[test]
fn hosting_and_calling_are_granted_independently() {
    for managed in BOTH_MODES {
        let (host, caller, other_host) = (key(1), key(2), key(3));
        let snapshot = build(&[
            (
                tunnel(managed, 0, true, std::slice::from_ref(&host)),
                Some(vec![caller.clone()]),
            ),
            // `caller` hosts this one, and `host` may not call it.
            (
                tunnel(managed, 1, true, &[caller.clone(), other_host.clone()]),
                None,
            ),
        ])
        .expect("valid policy");

        assert!(snapshot.allows_caller(0, &caller));
        assert!(!snapshot.allows_caller(0, &host), "hosting is not calling");
        assert!(!snapshot.allows_caller(1, &host), "one way only");
        assert!(snapshot.is_caller(&caller) && !snapshot.is_caller(&host));
        assert_eq!(
            snapshot.tunnel_index_for_endpoint_identity(&caller),
            Some(1)
        );
        for trusted in [&host, &caller, &other_host] {
            assert!(snapshot.authorizes_endpoint_identity(trusted));
        }
        assert!(!snapshot.authorizes_endpoint_identity(&key(4)));
    }
}

#[test]
fn a_caller_key_authenticates_without_hosting_anything() {
    for managed in BOTH_MODES {
        let caller = key(2);
        let authorization = RelayAuthorization::from_shared_tunnels(
            &relay_hostname(),
            &[(
                tunnel(managed, 0, true, &[key(1)]),
                Some(vec![caller.clone()]),
            )],
        )
        .expect("valid policy");
        assert!(authorization.authorizes_endpoint_identity(&caller));
        assert_eq!(
            authorization
                .state()
                .current()
                .tunnel_index_for_endpoint_identity(&caller),
            None
        );
    }
}

#[test]
fn a_tunnel_grants_only_the_work_its_policy_names() {
    for managed in BOTH_MODES {
        let snapshot = build(&[
            (tunnel(managed, 0, true, &[key(1)]), None),
            (tunnel(managed, 1, true, &[key(2)]), Some(Vec::new())),
            (tunnel(managed, 2, false, &[key(3)]), Some(vec![key(1)])),
        ])
        .expect("valid policy");
        let grants = |visitor, peer| Availability { visitor, peer };
        assert_eq!(snapshot.hosted_work(0), grants(true, false));
        assert_eq!(snapshot.hosted_work(1), grants(true, true));
        assert_eq!(snapshot.hosted_work(2), grants(false, true));
        assert!(
            !snapshot.allows_caller(1, &key(1)),
            "an empty list denies every caller"
        );
        assert_eq!(
            snapshot.tunnel_index_for_public_hostname(
                &PublicHostname::try_from("app2.example.test").expect("name")
            ),
            None,
            "a peer-only Tunnel routes no Visitor"
        );
    }
}

#[test]
fn a_tunnel_without_visitor_hostnames_requires_peer_policy() {
    for managed in BOTH_MODES {
        assert!(build(&[(tunnel(managed, 0, false, &[key(1)]), None)]).is_err());
        assert!(build(&[(tunnel(managed, 0, false, &[key(1)]), Some(Vec::new()))]).is_ok());
    }
}

#[test]
fn a_hosting_key_belongs_to_one_tunnel_but_may_call_many() {
    for managed in BOTH_MODES {
        let shared = key(1);
        let refused = build(&[
            (
                tunnel(managed, 0, true, std::slice::from_ref(&shared)),
                None,
            ),
            (
                tunnel(managed, 1, true, std::slice::from_ref(&shared)),
                None,
            ),
        ]);
        assert!(refused.is_err(), "one hosting Tunnel per key");
        let calls = Some(vec![shared.clone()]);
        let snapshot = build(&[
            (
                tunnel(managed, 0, true, std::slice::from_ref(&shared)),
                calls.clone(),
            ),
            (tunnel(managed, 1, true, &[key(2)]), calls.clone()),
            (tunnel(managed, 2, true, &[key(3)]), calls),
        ])
        .expect("valid policy");
        assert!((0..3).all(|index| snapshot.allows_caller(index, &shared)));
    }
}

/// `tunnels` Tunnels with `callers` caller keys each, every key new.
fn filled(managed: bool, tunnels: usize, callers: usize) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    (0..tunnels)
        .map(|index| {
            let grants = (0..callers).map(|caller| key(1_000_000 + index * callers + caller));
            (
                tunnel(managed, index, true, &[key(index)]),
                Some(grants.collect()),
            )
        })
        .collect()
}

#[test]
fn both_modes_bound_callers_per_tunnel() {
    assert_eq!(MAX_CALLERS_PER_TUNNEL, 256);
    for managed in BOTH_MODES {
        assert!(build(&filled(managed, 1, 256)).is_ok());
        let error = build(&filled(managed, 1, 257)).expect_err("one caller too many");
        assert!(
            error.to_string().contains("allow-peers-per-tunnel"),
            "{error}"
        );
        assert!(!error.to_string().contains("rw1"), "no key in the error");
    }
}

#[test]
fn both_modes_bound_callers_per_relay_by_distinct_tunnel_and_key() {
    assert_eq!(MAX_CALLERS_PER_RELAY, 16_384);
    for managed in BOTH_MODES {
        // The same 256 keys on every Tunnel still count once per Tunnel.
        let same = |tunnels| {
            let callers: Vec<_> = (0..256).map(|caller| key(1_000_000 + caller)).collect();
            (0..tunnels)
                .map(|index| {
                    (
                        tunnel(managed, index, true, &[key(index)]),
                        Some(callers.clone()),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert!(build(&same(64)).is_ok());
        assert!(build(&same(65)).is_err());

        let mut full = filled(managed, 64, 256);
        assert!(build(&full).is_ok());
        full.push((tunnel(managed, 64, true, &[key(64)]), Some(vec![key(9)])));
        let error = build(&full).expect_err("one grant too many");
        assert!(error.to_string().contains("allow-peers-total"), "{error}");
    }
}

#[test]
fn repeated_callers_count_once() {
    for managed in BOTH_MODES {
        let mut tunnels = filled(managed, 64, 256);
        for (_, callers) in &mut tunnels {
            let callers = callers.as_mut().expect("policy");
            callers.extend(callers.clone());
        }
        let repeated = build(&tunnels).expect("repeats add nothing");
        let plain = build(&filled(managed, 64, 256)).expect("valid policy");
        assert!(repeated.is_equivalent_to(&plain));
    }
}

#[test]
fn a_changed_caller_grant_is_a_changed_policy() {
    for managed in BOTH_MODES {
        // Both policies trust the same keys, so only the grant itself differs.
        let policy = |caller| {
            build(&[
                (tunnel(managed, 0, true, &[key(1)]), Some(vec![key(caller)])),
                (tunnel(managed, 1, true, &[key(2)]), None),
                (tunnel(managed, 2, true, &[key(3)]), None),
            ])
            .expect("valid policy")
        };
        assert!(!policy(2).is_equivalent_to(&policy(3)));
    }
}
