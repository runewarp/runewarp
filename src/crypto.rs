//! The TLS crypto providers behind every Runewarp TLS configuration.
//!
//! Runewarp passes a provider explicitly to every rustls and Quinn configuration it builds and
//! never installs a process-wide default. A host that embeds Runewarp and installs its own default
//! provider therefore changes nothing about Runewarp's links.
//!
//! Controlled links, where Runewarp or a Control server runs both ends, use
//! [`controlled_server_config_builder`] and [`controlled_client_config_builder`]. Every other
//! link uses [`provider()`] with rustls's default versions.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::{AlertDescription, ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(default_provider()));

static CONTROLLED_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    })
});

/// The aws-lc-rs provider with its default algorithms.
///
/// Its key exchange groups prefer hybrid X25519MLKEM768 and fall back to classical groups.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// A server config builder on [`provider()`] with rustls's safe default protocol versions.
pub(crate) fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect(DEFAULT_VERSIONS_SUPPORTED)
}

/// A client config builder on [`provider()`] with rustls's safe default protocol versions.
pub(crate) fn client_config_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect(DEFAULT_VERSIONS_SUPPORTED)
}

/// A server config builder for a controlled link: TLS 1.3 with X25519MLKEM768 only.
///
/// See [`controlled_client_config_builder`].
pub(crate) fn controlled_server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(Arc::clone(&CONTROLLED_PROVIDER))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect(TLS13_SUPPORTED)
}

/// A client config builder for a controlled link: TLS 1.3 with X25519MLKEM768 only.
///
/// X25519MLKEM768 exists only in TLS 1.3, so the link is TLS 1.3 only. With the hybrid group as
/// the only key exchange group, a client sends only the hybrid key share and lists only that group,
/// so it never offers a classical share a peer could pick. A server that sends a HelloRetryRequest
/// for any other group is refused, and a server finds no common group with a classical-only
/// client and fails the handshake. Cipher suites and signature algorithms stay the provider's
/// TLS 1.3 defaults, which keep the TLS_AES_128_GCM_SHA256 suite that QUIC Initial packets use.
pub(crate) fn controlled_client_config_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::clone(&CONTROLLED_PROVIDER))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect(TLS13_SUPPORTED)
}

/// Whether a failed controlled-link handshake may mean the peer lacks TLS 1.3 or X25519MLKEM768.
///
/// A failure this side detects is certain. A failure the peer reports arrives as a
/// handshake_failure, protocol_version or insufficient_security alert. Those alerts also cover
/// other mismatches, such as cipher suites or signature schemes, so they are only likely.
pub(crate) fn is_key_exchange_policy_failure(error: &rustls::Error) -> bool {
    use rustls::PeerIncompatible::{
        NoKxGroupsInCommon, ServerTlsVersionIsDisabledByOurConfig,
        SupportedVersionsExtensionRequired,
    };
    match error {
        rustls::Error::AlertReceived(alert) => KEY_EXCHANGE_POLICY_ALERTS.contains(alert),
        rustls::Error::PeerIncompatible(
            NoKxGroupsInCommon
            | ServerTlsVersionIsDisabledByOurConfig
            | SupportedVersionsExtensionRequired,
        ) => true,
        rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup,
        ) => true,
        _ => false,
    }
}

/// TLS alerts a controlled-link peer sends when the peers share no key exchange group or version.
pub(crate) const KEY_EXCHANGE_POLICY_ALERTS: [AlertDescription; 3] = [
    AlertDescription::HandshakeFailure,
    AlertDescription::ProtocolVersion,
    AlertDescription::InsufficientSecurity,
];

/// What a controlled-link peer needs when [`is_key_exchange_policy_failure`] holds.
///
/// A received alert can't prove the cause, so this states the requirement rather than claiming
/// the peer lacks it.
pub(crate) const HYBRID_KEY_EXCHANGE_REQUIRED: &str = "must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't";

/// The aws-lc-rs default provider has cipher suites and key exchange groups for TLS 1.3 and
/// TLS 1.2, so selecting the default versions cannot fail.
const DEFAULT_VERSIONS_SUPPORTED: &str =
    "the aws-lc-rs default provider supports the default TLS versions";

/// The controlled provider keeps the default TLS 1.3 cipher suites and X25519MLKEM768, a TLS 1.3
/// group, so selecting TLS 1.3 cannot fail.
const TLS13_SUPPORTED: &str = "the controlled provider supports TLS 1.3";
