/// #552: does narrowing Static Authorization retire a live association and leave others alone?
#[tokio::test(flavor = "multi_thread")]
async fn research552_association_revocation() {
    let backend = Backend::start(false);
    let runtimes = Runtimes::start(Limits::default(), Some(backend.address())).await;
    let visitor = backend.connect(runtimes.relay_address).await;
    echo(&visitor, b"before").await;
    runtimes.reaches((0, 1), 1).await;

    let hostname = RelayHostname::try_from("localhost").unwrap();
    let identity = crate::IdentityKey::from_pem(
        &std::fs::read_to_string(runtimes.directory.path().join("identity.key")).unwrap(),
    )
    .unwrap();
    runtimes
        .router
        .replace_static_authorization(
            &hostname,
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![
                    PublicHostname::try_from("other.example.test").unwrap().into(),
                ],
                authorized_endpoint_identities: vec![identity.endpoint_identity()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )
        .await
        .unwrap();
    let placed = runtimes
        .router
        .place_visitor_quic(&PublicHostname::try_from(APP).unwrap(), [127, 0, 0, 1].into(), 1200)
        .map(|_| ());
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (mut send, mut receive) = visitor.open_bi().await.unwrap();
    send.write_all(b"after").await.unwrap();
    send.finish().unwrap();
    let after = timeout(Duration::from_secs(3), receive.read_to_end(16)).await;
    println!(
        "\nASSOC-REVOKE fresh_placement={placed:?} live_echo_2s_after_revocation={after:?} relay_counts={:?} endpoint_associations={}",
        runtimes.associations.counts(),
        runtimes.endpoint_associations()
    );
}
