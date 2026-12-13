//! A Static process reloads its config: its Relay addresses, pins and Services change together.

use super::*;
use crate::endpoint::StaticRelays;

/// A Static process that uses the Relays in `relays`.
pub(super) fn fixed(
    key: &GeneratedEndpointIdentity,
    network: &Network,
    local: Local,
    relays: &[&str],
) -> (Daemon, StaticRelays) {
    let relays: Vec<_> = relays.iter().map(|name| address(name)).collect();
    let seeded = relays.clone();
    let (daemon, controller) = Daemon::under(key, network, local, |factory| {
        let mut controller =
            AddressController::for_static(factory).with_graceful_shutdown_duration(GRACE);
        controller.seed_configured(seeded);
        let relays = controller.static_relays().expect("Static");
        (controller, relays)
    });
    daemon.forwarding.relays.assign(relays);
    (daemon, controller)
}

#[tokio::test]
async fn a_static_reload_changes_everything_or_nothing() {
    let (home_key, laptop_key) = (key(), key());
    let policy = [
        tunnel("home", None, &[&home_key], Some(&[&laptop_key])),
        tunnel("laptop", None, &[&laptop_key], Some(&[&home_key])),
    ];
    let relays = [(); 2].map(|()| Arc::new(Harness::new(&policy)));
    let network = Network::default();
    network.serve("a.test", &[&relays[0]]);
    network.serve("b.test", &[&relays[1]]);
    let backend = TcpBackend::echoing().await;
    let hosting = Local::hosting(vec![offered("ssh", &backend, &[&laptop_key])], false);
    let (_home, _relays) = fixed(&home_key, &network, hosting, &["a.test", "b.test"]);
    // Laptop admits home by the alias that its own pin names.
    let mut db = offered("db", &backend, &[]);
    db.allow = Some(vec![alias("home")]);
    let mut local = Local::hosting(vec![db], false);
    local.pins = vec![("home".to_owned(), home_key.endpoint_identity.clone())];
    local.forwards = vec![alias("home")];
    let (laptop, controller) = fixed(&laptop_key, &network, local.clone(), &["a.test"]);
    let to_ssh = laptop.forward("home", "ssh").await;
    let mut admitted = Echo::soon(&to_ssh).await;

    // Without the pin that its Service needs, the new config changes no address either.
    let unpinned = Local {
        pins: Vec::new(),
        ..local.clone()
    };
    let moved = vec![address("b.test")];
    let refused = (laptop.forwarding).reload_static(unpinned.config(), moved.clone(), &controller);
    assert!(refused.is_err());
    sleep(BRIEF).await;
    admitted.round(b"nothing changed").await;
    Echo::open(&to_ssh).await;
    assert_eq!(laptop.dialed(), [address("a.test")]);

    // With it, new flows use the new address, and the old one ends with the flow it has.
    (laptop.forwarding)
        .reload_static(local.config(), moved, &controller)
        .expect("valid config");
    let mut on_b = Echo::soon(&to_ssh).await;
    assert_eq!(laptop.dialed(), [address("a.test"), address("b.test")]);
    admitted.round(b"still admitted").await;
    assert_eq!(relays[0].router.active_connection_count().await, 2);
    drop(admitted);
    relays[0].settled(1).await;
    on_b.round(b"unharmed").await;
}
