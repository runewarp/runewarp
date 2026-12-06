//! The TLS crypto provider behind every Runewarp TLS configuration.
//!
//! Runewarp passes [`provider()`] explicitly to every rustls and Quinn configuration it builds and
//! never installs a process-wide default. A host that embeds Runewarp and installs its own default
//! provider therefore changes nothing about Runewarp's links.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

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

/// The aws-lc-rs default provider has cipher suites and key exchange groups for TLS 1.3 and
/// TLS 1.2, so selecting the default versions cannot fail.
const DEFAULT_VERSIONS_SUPPORTED: &str =
    "the aws-lc-rs default provider supports the default TLS versions";
