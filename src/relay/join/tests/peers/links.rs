//! The inner handshake: who may finish it, what it negotiates and what the Relay sees.

use super::*;

/// The key a connection's peer proved in its handshake.
fn proven_key(connection: &quinn::Connection) -> Option<EndpointIdentity> {
    crate::quic::peer_endpoint_identity(connection)
}

fn handshake(connection: &quinn::Connection) -> quinn::crypto::rustls::HandshakeData {
    *connection
        .handshake_data()
        .expect("handshake done")
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .expect("rustls")
}

#[tokio::test]
async fn both_ends_prove_their_exact_keys_over_hybrid_tls_without_sni() {
    let (caller_key, host_key) = (key(), key());
    let relay = relay(&[&host_key], &[&caller_key]);
    let mut host = Node::new(&host_key, vec![service("ssh", None, None, &[])]);
    host.join(&relay, "a.test", PEER).await;
    let mut caller = Node::new(&caller_key, Vec::new());
    caller.join(&relay, "a.test", NONE).await;

    let called = caller.link(&host_key).await.expect("a link");
    let hosted = host.hosted().await;
    assert_eq!(
        (called.health(), hosted.health()),
        (Health::Ready, Health::Ready)
    );
    assert_eq!(
        proven_key(called.connection()),
        Some(host_key.endpoint_identity.clone())
    );
    assert_eq!(
        proven_key(hosted.connection()),
        Some(caller_key.endpoint_identity.clone())
    );
    for connection in [called.connection(), hosted.connection()] {
        let handshake = handshake(connection);
        assert_eq!(
            handshake.negotiated_key_exchange_group,
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(handshake.protocol.as_deref(), Some(&b"h3"[..]));
        // The host heard no name: the caller sends no SNI.
        assert_eq!(handshake.server_name, None);
    }
    // Each end proved its direction before the link counted as ready.
    assert!(*called.proofs().borrow() >= 1);
    assert!(*hosted.proofs().borrow() >= 1);
}

#[tokio::test]
async fn a_setup_given_up_before_its_proof_closes_the_link_at_both_ends() {
    let (caller_key, host_key) = (key(), key());
    let relay = relay(&[&host_key], &[&caller_key]);
    let mut host = Node::new(&host_key, vec![service("ssh", None, None, &[])]);
    host.join(&relay, "a.test", PEER).await;
    // The host is not ready at the caller's first check, and the caller waits long to ask again.
    let checks = CheckTiming {
        reprobe: Duration::from_secs(60),
        ..QUICK
    };
    let mut caller = Node::with(
        &caller_key,
        Setup {
            timing: PeerTiming {
                checks,
                ..PeerTiming::default()
            },
            ..Setup::default()
        },
    );
    caller.join(&relay, "a.test", NONE).await;
    let (links, target) = (caller.links.clone(), host_key.endpoint_identity.clone());
    let linking = tokio::spawn(async move { links.link(&target).await.map(|_| ()) });

    let hosted = host.hosted().await;
    assert!(!linking.is_finished());
    linking.abort();
    timeout(STEP, hosted.retired())
        .await
        .expect("the host's end closes");
}

#[tokio::test]
async fn another_key_behind_the_destination_ends_the_attempt_before_any_backend() {
    let (caller_key, host_key, impostor) = (key(), key(), key());
    let backend = TcpBackend::start(b"").await;
    let relay = relay(&[&host_key], &[&caller_key]);
    // The host's Tunnel key is the one the caller pinned, but its links present another.
    let mut host = Node::with(
        &host_key,
        Setup {
            services: vec![service("ssh", Some(backend.address), None, &[])],
            inner: Some(impostor),
            ..Setup::default()
        },
    );
    host.join(&relay, "a.test", PEER).await;
    let mut caller = Node::new(&caller_key, Vec::new());
    caller.join(&relay, "a.test", NONE).await;

    assert!(matches!(
        caller.link(&host_key).await,
        Err(LinkError::Mismatch)
    ));
    let forward = caller.forward_tcp(&host_key, "ssh").await;
    assert!(
        tcp_exchange(forward.address(), b"hello")
            .await
            .is_err_or_empty()
    );
    assert_eq!(backend.accepted(), 0);
}

#[tokio::test]
async fn a_caller_whose_link_key_is_not_the_announced_one_is_refused() {
    let (caller_key, host_key, other) = (key(), key(), key());
    let backend = TcpBackend::start(b"").await;
    let relay = relay(&[&host_key], &[&caller_key]);
    let mut host = Node::new(
        &host_key,
        vec![service("ssh", Some(backend.address), None, &[])],
    );
    host.join(&relay, "a.test", PEER).await;
    // The Relay announces the caller's Tunnel key, but its links present another.
    let mut caller = Node::with(
        &caller_key,
        Setup {
            inner: Some(other),
            ..Setup::default()
        },
    );
    caller.join(&relay, "a.test", NONE).await;

    assert!(matches!(
        caller.link(&host_key).await,
        Err(LinkError::Refused(LinkRefusal::Unavailable))
    ));
    assert!(
        timeout(BRIEF, host.hosted()).await.is_err(),
        "nothing hosted"
    );
    assert_eq!(backend.accepted(), 0);
}

/// Whether an exchange failed or ended without an answer.
trait Failed {
    fn is_err_or_empty(&self) -> bool;
}

impl Failed for std::io::Result<Vec<u8>> {
    fn is_err_or_empty(&self) -> bool {
        self.as_ref().map_or(true, Vec::is_empty)
    }
}
