//! Persistent Forwards (`Bindings`) resolve literal keys and local `[peers]` only. One-shot
//! `runewarp connect` (`OneShotBinding`) resolves local `[peers]` ahead of Control's directory.

use super::*;
use crate::endpoint::peer::{
    Bindings, OneShotBinding, PeerName, ReloadError, Retire, Selected, ServiceConfig,
};

fn alias(name: &str) -> PeerName {
    PeerName::Alias(name.to_owned())
}

fn pin(name: &str, key: &GeneratedEndpointIdentity) -> (String, EndpointIdentity) {
    (name.to_owned(), key.endpoint_identity.clone())
}

/// Laptop's own Service, which admits `allow`.
fn db(allow: Vec<PeerName>) -> ServiceConfig {
    ServiceConfig {
        name: "db".to_owned(),
        tcp: Some(localhost().to_string()),
        udp: None,
        allow: Some(allow),
    }
}

/// `shadowed` and `pinned` each serve `ssh` to laptop. `silent` joins but never answers an offer.
struct World {
    relay: Harness,
    laptop: Node,
    pinned: GeneratedEndpointIdentity,
    shadowed: GeneratedEndpointIdentity,
    silent: GeneratedEndpointIdentity,
    pinned_ssh: TcpBackend,
    shadowed_ssh: TcpBackend,
    _hosts: Vec<Node>,
    _silent: Peer,
}

impl World {
    async fn start() -> Self {
        let (laptop_key, pinned, shadowed, silent) = (key(), key(), key(), key());
        let relay = Harness::new(&[
            tunnel("pinned", None, &[&pinned], Some(&[&laptop_key])),
            tunnel("shadowed", None, &[&shadowed], Some(&[&laptop_key])),
            tunnel("silent", None, &[&silent], Some(&[&laptop_key])),
            tunnel("laptop", None, &[&laptop_key], Some(&[&pinned])),
        ]);
        let (pinned_ssh, shadowed_ssh) = (TcpBackend::echoing().await, TcpBackend::echoing().await);
        let mut hosts = Vec::new();
        for (key, backend) in [(&pinned, &pinned_ssh), (&shadowed, &shadowed_ssh)] {
            let mut host = Node::new(
                key,
                vec![service("ssh", Some(backend.address), None, &[&laptop_key])],
            );
            host.join(&relay, "relay.example.test", PEER).await;
            hosts.push(host);
        }
        let silent_peer = relay.join_ready(&silent, PEER).await;
        let mut laptop = Node::new(&laptop_key, Vec::new());
        laptop.join(&relay, "relay.example.test", PEER).await;
        Self {
            relay,
            laptop,
            pinned,
            shadowed,
            silent,
            pinned_ssh,
            shadowed_ssh,
            _hosts: hosts,
            _silent: silent_peer,
        }
    }

    /// Laptop's persistent Forward bindings: local `[peers]` pins only, and Forwards to `home`
    /// and `quiet`.
    fn bindings(&self, local: Vec<(String, EndpointIdentity)>) -> Bindings {
        let links: Arc<dyn Retire> = self.laptop.links.clone();
        Bindings::start(
            local,
            &[alias("home"), alias("quiet")],
            self.laptop.services.clone(),
            links,
        )
    }

    async fn forward(&self, bindings: &Bindings, name: &str, service: &str) -> TcpForward {
        let target = bindings.target(&alias(name), service).expect("configured");
        TcpForward::bind(
            localhost(),
            target,
            self.laptop.links.clone(),
            self.laptop.counters.clone(),
            self.laptop.descriptors.clone(),
        )
        .await
        .expect("listener")
    }
}

#[tokio::test]
async fn removing_a_pin_stops_the_forward_and_retires_its_links_until_explicit_local_rebind() {
    let world = World::start().await;
    let bindings = world.bindings(vec![
        pin("home", &world.pinned),
        pin("quiet", &world.silent),
    ]);
    bindings
        .reload(
            vec![pin("home", &world.pinned), pin("quiet", &world.silent)],
            vec![db(vec![alias("home")])],
        )
        .expect("valid");
    let to_home = world.forward(&bindings, "home", "ssh").await;
    let to_quiet = world.forward(&bindings, "quiet", "ssh").await;
    let mut active = Echo::connect(&to_home).await;
    active.round(b"to the pinned key").await;
    // A dial that waits for a host that never answers.
    let mut dialing = Echo::connect(&to_quiet).await;
    timeout(STEP, async {
        while world.relay.admission.links_held().1 == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the setup is under way");

    // Laptop's Service still names `home`, which the reload removes: all of it is refused.
    assert_eq!(
        bindings.reload(Vec::new(), vec![db(vec![alias("home")])]),
        Err(ReloadError::UnknownInboundAlias)
    );
    active.round(b"nothing changed").await;
    assert!(
        world
            .laptop
            .services
            .admits(&world.pinned.endpoint_identity)
    );

    // The same removal with a valid inbound policy, which also moves db from home to a key.
    let started = Instant::now();
    let by_key = || {
        db(vec![PeerName::Key(
            world.shadowed.endpoint_identity.clone(),
        )])
    };
    bindings.reload(Vec::new(), vec![by_key()]).expect("valid");

    active.refuses().await;
    dialing.refuses().await;
    timeout(STEP, async {
        while world.relay.admission.links_held() != (0, 0) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the link and the setup end");
    assert!(
        started.elapsed() < LINK_SETUP_BUDGET,
        "the dial was cancelled"
    );
    assert!(
        !world
            .laptop
            .services
            .admits(&world.pinned.endpoint_identity)
    );
    assert!(
        world
            .laptop
            .services
            .admits(&world.shadowed.endpoint_identity)
    );
    let home_target = bindings.target(&alias("home"), "ssh").expect("configured");
    assert_eq!(*home_target.binding.borrow(), Selected::Unresolved);
    Echo::connect(&to_home).await.refuses().await;
    assert_eq!(
        world.shadowed_ssh.accepted(),
        0,
        "nothing reached the unpinned key"
    );
    assert_eq!(world.pinned_ssh.accepted(), 1);

    // An explicit local pin rebinds it.
    bindings
        .reload(vec![pin("home", &world.shadowed)], vec![by_key()])
        .expect("valid");
    Echo::connect(&to_home).await.round(b"rebound").await;
    assert_eq!(world.shadowed_ssh.accepted(), 1);
}

#[tokio::test]
async fn a_fresh_start_without_a_local_pin_leaves_persistent_forwards_unresolved() {
    let world = World::start().await;
    // A fresh start (such as after restart) with no local `[peers]` entry leaves Forwards
    // unresolved and refuses traffic.
    let bindings = world.bindings(Vec::new());
    let to_home = world.forward(&bindings, "home", "ssh").await;

    Echo::connect(&to_home).await.refuses().await;

    assert_eq!(world.pinned_ssh.accepted(), 0);
    assert_eq!(world.shadowed_ssh.accepted(), 0);
    for name in ["home", "quiet"] {
        let target = bindings.target(&alias(name), "ssh").expect("configured");
        assert_eq!(*target.binding.borrow(), Selected::Unresolved);
    }
}

#[tokio::test]
async fn a_rebound_pin_ends_old_flows_before_new_ones_use_the_new_key() {
    let world = World::start().await;
    let bindings = world.bindings(vec![pin("home", &world.pinned)]);
    let to_home = world.forward(&bindings, "home", "ssh").await;
    let mut before = Echo::connect(&to_home).await;
    before.round(b"old key").await;

    bindings
        .reload(vec![pin("home", &world.shadowed)], Vec::new())
        .expect("valid");

    before.refuses().await;
    Echo::connect(&to_home).await.round(b"new key").await;
    assert_eq!(
        (world.pinned_ssh.accepted(), world.shadowed_ssh.accepted()),
        (1, 1)
    );
}

#[test]
fn one_shot_binding_resolves_local_pins_ahead_of_control_and_follows_directory_when_unpinned() {
    let (pinned, first, second) = (key(), key(), key());

    // Unpinned one-shot call follows Control's directory updates.
    let unpinned = OneShotBinding::start(Vec::new(), vec![pin("home", &first)], alias("home"));
    let watch = unpinned.binding();
    assert_eq!(
        *watch.borrow(),
        Selected::Key(first.endpoint_identity.clone())
    );

    unpinned.apply_managed(vec![pin("home", &second)]);
    assert_eq!(
        *watch.borrow(),
        Selected::Key(second.endpoint_identity.clone())
    );

    unpinned.apply_managed(Vec::new());
    assert_eq!(*watch.borrow(), Selected::Unresolved);

    unpinned.apply_managed(vec![pin("home", &second)]);
    assert_eq!(
        *watch.borrow(),
        Selected::Key(second.endpoint_identity.clone())
    );

    // Pinned one-shot call stays strictly on the local `[peers]` pin regardless of Control.
    let local_pinned = OneShotBinding::start(
        vec![pin("home", &pinned)],
        vec![pin("home", &first)],
        alias("home"),
    );
    let pinned_watch = local_pinned.binding();
    assert_eq!(
        *pinned_watch.borrow(),
        Selected::Key(pinned.endpoint_identity.clone())
    );

    local_pinned.apply_managed(vec![pin("home", &second)]);
    assert_eq!(
        *pinned_watch.borrow(),
        Selected::Key(pinned.endpoint_identity.clone())
    );

    local_pinned.apply_managed(Vec::new());
    assert_eq!(
        *pinned_watch.borrow(),
        Selected::Key(pinned.endpoint_identity.clone())
    );
}

#[test]
fn names_that_local_pins_shadow_are_counted_in_a_warning_and_never_written() {
    let (mine, theirs) = (key(), key());
    let mut binding = None;
    let mut warned = |action: &mut dyn FnMut(&mut Option<OneShotBinding>)| {
        let logs = crate::quic::tests::capture_logs(|| action(&mut binding));
        let secrets = [
            "home".to_owned(),
            "office".to_owned(),
            mine.endpoint_identity.to_string(),
            theirs.endpoint_identity.to_string(),
        ];
        for secret in secrets {
            assert!(!logs.contains(&secret), "{logs}");
        }
        logs.lines()
            .filter(|line| line.contains("WARN") && line.contains("[peers]"))
            .map(|line| line.split_once("names=").expect("a count").1.to_owned())
            .collect::<Vec<_>>()
    };
    let local = vec![pin("home", &mine), pin("office", &mine)];
    let managed = vec![pin("home", &theirs), pin("office", &mine)];
    // `office` is the same key either way, so there is nothing to choose between.
    assert_eq!(
        warned(&mut |binding| {
            *binding = Some(OneShotBinding::start(
                local.clone(),
                managed.clone(),
                alias("home"),
            ));
        }),
        ["1"]
    );
    let apply = |managed: Vec<(String, EndpointIdentity)>| {
        move |binding: &mut Option<OneShotBinding>| {
            let binding = binding.as_ref().expect("started");
            binding.apply_managed(managed.clone());
        }
    };
    let silent = Vec::<String>::new();
    assert_eq!(
        warned(&mut apply(managed.clone())),
        silent,
        "once is enough"
    );
    let both = vec![pin("home", &theirs), pin("office", &theirs)];
    assert_eq!(warned(&mut apply(both.clone())), ["2"]);
    assert_eq!(warned(&mut apply(Vec::new())), silent);
    assert_eq!(warned(&mut apply(both)), ["2"]);
}
