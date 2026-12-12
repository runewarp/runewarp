//! A host that embeds Runewarp may install its own process-wide rustls provider. Runewarp builds
//! every TLS configuration with its own provider, so the host's choice must not change what a
//! Tunnel negotiates.
//!
//! This file is its own test binary because installing a process default is process-global.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use runewarp::{
    Endpoint, EndpointConnectConfig, IdentityRole, make_endpoint_tunnel_h3_config,
    make_relay_tunnel_h3_config,
};
use rustls::NamedGroup;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::time::timeout;

#[tokio::test]
async fn a_host_installed_classical_provider_does_not_change_tunnel_key_exchange() -> io::Result<()>
{
    CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..default_provider()
    }
    .install_default()
    .map_err(|_| io::Error::other("a process default provider was already installed"))?;
    assert_eq!(
        CryptoProvider::get_default()
            .map(|provider| provider.kx_groups.len())
            .unwrap_or_default(),
        1,
        "the host's classical-only provider is the process default"
    );

    assert_eq!(
        tunnel_key_exchange_group().await?,
        NamedGroup::X25519MLKEM768
    );
    Ok(())
}

/// Connects a real Endpoint to a Relay through the public Tunnel config builders and returns the
/// key exchange group the Relay negotiated.
async fn tunnel_key_exchange_group() -> io::Result<NamedGroup> {
    let relay_hostname = runewarp::RelayHostname::try_from("tunnel.example.test").unwrap();
    let identity_key = runewarp::IdentityKey::generate().map_err(io::Error::other)?;
    let identity = identity_key
        .tls_credentials(IdentityRole::Endpoint)
        .map_err(io::Error::other)?;
    let relay_certificate = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .map_err(io::Error::other)?;
    let certificate = CertificateDer::from(relay_certificate.cert);
    let private_key: PrivateKeyDer<'static> =
        PrivatePkcs8KeyDer::from(relay_certificate.signing_key.serialize_der()).into();
    let authorization = runewarp::RelayAuthorization::from_static_tunnels(
        &relay_hostname,
        &[runewarp::RelayTunnelConfig {
            id: None,
            public_hostnames: vec![
                runewarp::PublicHostname::try_from("app.example.test")
                    .unwrap()
                    .into(),
            ],
            authorized_endpoint_identities: vec![identity_key.endpoint_identity()],
            http_redirect: true,
            visitor_networks: None,
            visitor_protocols: Default::default(),
        }],
    )
    .map_err(io::Error::other)?;
    let relay_endpoint = quinn::Endpoint::server(
        make_relay_tunnel_h3_config(
            vec![certificate.clone()],
            private_key,
            Arc::new(authorization),
        )
        .map_err(io::Error::other)?,
        localhost(),
    )?;
    let mut roots = RootCertStore::empty();
    roots.add(certificate).map_err(io::Error::other)?;
    let endpoint_config = EndpointConnectConfig {
        local_bind_addr: localhost(),
        relay_addr: relay_endpoint.local_addr()?,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: "127.0.0.1:443".to_owned(),
        quic_client_config: make_endpoint_tunnel_h3_config(
            roots,
            identity.cert_chain,
            identity.private_key,
        )
        .map_err(io::Error::other)?,
    };

    let relay = tokio::spawn(async move {
        let incoming = timeout(Duration::from_secs(5), relay_endpoint.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "accept timed out"))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "relay endpoint closed"))?;
        let connection = timeout(Duration::from_secs(5), incoming)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?
            .map_err(io::Error::other)?;
        let group = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .map(|data| data.negotiated_key_exchange_group)
            .ok_or_else(|| io::Error::other("missing rustls handshake data"))?;
        let tunnel = runewarp::tunnel::RelayTunnel::establish(
            connection,
            relay_hostname,
            runewarp::tunnel::RelayRuntimeGeneration::generate(),
        )
        .await
        .map_err(io::Error::other)?;
        let _ = tunnel.closed().await;
        Ok::<NamedGroup, io::Error>(group)
    });

    let endpoint = Endpoint::connect(endpoint_config)
        .await
        .map_err(io::Error::other)?;
    drop(endpoint);
    relay
        .await
        .map_err(|join_error| io::Error::other(format!("relay task failed: {join_error}")))?
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}
