//! Forwards that name a peer by alias, while local pins and the Managed directory change.

use super::*;
use crate::endpoint::peer::{Bindings, PeerName, ReloadError, Retire, Selected, ServiceConfig};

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

    /// Laptop's bindings: `local` pins, the Managed directory `managed`, and Forwards to `home`
    /// and `quiet`.
    fn bindings(
        &self,
        local: Vec<(String, EndpointIdentity)>,
        managed: Vec<(String, EndpointIdentity)>,
    ) -> Bindings {
        let links: Arc<dyn Retire> = self.laptop.links.clone();
        Bindings::start(
            local,
            managed,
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
async fn removing_a_pin_that_hides_a_directory_key_disables_the_forward() {
    let world = World::start().await;
    let bindings = world.bindings(
        vec![pin("home", &world.pinned), pin("quiet", &world.silent)],
        vec![pin("home", &world.shadowed), pin("quiet", &world.shadowed)],
    );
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
    Echo::connect(&to_home).await.refuses().await;

    // Another snapshot naming the hidden key does not bring the Forward back.
    bindings.apply_managed(vec![pin("home", &world.shadowed)]);
    Echo::connect(&to_home).await.refuses().await;
    assert_eq!(
        world.shadowed_ssh.accepted(),
        0,
        "nothing reached the hidden key"
    );
    assert_eq!(world.pinned_ssh.accepted(), 1);

    // An explicit local pin does.
    bindings
        .reload(vec![pin("home", &world.shadowed)], vec![by_key()])
        .expect("valid");
    Echo::connect(&to_home).await.round(b"rebound").await;
    assert_eq!(world.shadowed_ssh.accepted(), 1);
}

#[tokio::test]
async fn a_fresh_start_resolves_from_its_own_inputs() {
    let world = World::start().await;
    // What a restarted process sees after the pin was removed.
    let bindings = world.bindings(Vec::new(), vec![pin("home", &world.shadowed)]);
    let to_home = world.forward(&bindings, "home", "ssh").await;

    Echo::connect(&to_home).await.round(b"fresh").await;

    assert_eq!(world.shadowed_ssh.accepted(), 1);
    let quiet = bindings.target(&alias("quiet"), "ssh").expect("configured");
    assert_eq!(*quiet.binding.borrow(), Selected::Unresolved);
}

#[tokio::test]
async fn a_rebound_pin_ends_old_flows_before_new_ones_use_the_new_key() {
    let world = World::start().await;
    let bindings = world.bindings(vec![pin("home", &world.pinned)], Vec::new());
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

#[tokio::test]
async fn a_directory_change_moves_a_forward_no_pin_covers() {
    let world = World::start().await;
    let bindings = world.bindings(Vec::new(), vec![pin("home", &world.pinned)]);
    let to_home = world.forward(&bindings, "home", "ssh").await;
    let mut before = Echo::connect(&to_home).await;
    before.round(b"first directory key").await;

    bindings.apply_managed(vec![pin("home", &world.shadowed)]);

    before.refuses().await;
    Echo::connect(&to_home).await.round(b"second").await;
    assert_eq!(
        (world.pinned_ssh.accepted(), world.shadowed_ssh.accepted()),
        (1, 1)
    );
    // Removed from the directory: nothing to reach until it returns.
    bindings.apply_managed(Vec::new());
    Echo::connect(&to_home).await.refuses().await;
    bindings.apply_managed(vec![pin("home", &world.shadowed)]);
    Echo::connect(&to_home).await.round(b"back").await;
}

#[test]
fn names_that_local_pins_shadow_are_counted_in_a_warning_and_never_written() {
    struct NoLinks;
    impl Retire for NoLinks {
        fn retire(&self, _key: &EndpointIdentity) {}
    }
    let (mine, theirs) = (key(), key());
    let services = Services::new(Vec::new(), Arc::new(Semaphore::new(1)));
    let mut bindings = None;
    let mut warned = |action: &mut dyn FnMut(&mut Option<Bindings>)| {
        let logs = crate::quic::tests::capture_logs(|| action(&mut bindings));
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
        warned(&mut |bindings| {
            *bindings = Some(Bindings::start(
                local.clone(),
                managed.clone(),
                &[],
                services.clone(),
                Arc::new(NoLinks),
            ));
        }),
        ["1"]
    );
    let apply = |managed: Vec<(String, EndpointIdentity)>| {
        move |bindings: &mut Option<Bindings>| {
            let bindings = bindings.as_ref().expect("started");
            bindings.apply_managed(managed.clone());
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
    let mut unpinned = |bindings: &mut Option<Bindings>| {
        let bindings = bindings.as_ref().expect("started");
        bindings
            .reload(vec![pin("office", &mine)], Vec::new())
            .expect("valid");
    };
    assert_eq!(warned(&mut unpinned), ["1"]);
}
