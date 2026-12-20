//! Control TLS material loaded once per Managed-session connection.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::RootCertStore;

use crate::identity::format_identity_change_error;
use crate::tls_material::load_certificate_chain;
use crate::{ControlTrust, EndpointIdentity, IdentityKey, IdentityRole};

/// ALPN token for mandatory HTTP/2. HTTP/1.1 is never offered.
pub(crate) const CONTROL_ALPN_H2: &[u8] = b"h2";

/// Role identity key presented to Control over mTLS.
///
/// The certificate is built in memory from the key on every connection attempt.
#[derive(Clone, Debug)]
pub struct ControlRoleIdentityMaterial {
    pub role: IdentityRole,
    pub key_path: PathBuf,
}

/// Trust and identity inputs for one new Control connection.
#[derive(Clone, Debug)]
pub struct SessionMaterial {
    pub control_hostname: String,
    pub trust: ControlTrust,
    pub identity: ControlRoleIdentityMaterial,
}

/// Loaded rustls client config for one Control connection attempt.
pub(crate) struct ControlTlsMaterial {
    pub client_config: Arc<rustls::ClientConfig>,
    pub server_name: String,
    pub identity: EndpointIdentity,
}

#[derive(Debug)]
pub enum ControlTlsMaterialError {
    Trust(TrustLoadError),
    Identity(String),
    IdentityChanged {
        role: IdentityRole,
        expected: EndpointIdentity,
        found: EndpointIdentity,
    },
    ClientAuth(rustls::Error),
}

impl fmt::Display for ControlTlsMaterialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trust(error) => write!(formatter, "{error}"),
            Self::Identity(error) => write!(formatter, "{error}"),
            Self::IdentityChanged {
                role,
                expected,
                found,
            } => formatter.write_str(&format_identity_change_error(*role, expected, found)),
            Self::ClientAuth(error) => write!(formatter, "control client auth config: {error}"),
        }
    }
}

impl std::error::Error for ControlTlsMaterialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Trust(error) => Some(error),
            Self::ClientAuth(error) => Some(error),
            Self::Identity(_) | Self::IdentityChanged { .. } => None,
        }
    }
}

#[derive(Debug)]
pub enum TrustLoadError {
    NativeRoots { errors: usize },
    AddRoot(rustls::Error),
    CaFile(String),
}

impl fmt::Display for TrustLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeRoots { errors } => write!(
                formatter,
                "failed to load system trust store for Control ({errors} native cert errors)"
            ),
            Self::AddRoot(error) => write!(formatter, "invalid Control trust root: {error}"),
            Self::CaFile(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for TrustLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AddRoot(error) => Some(error),
            Self::CaFile(_) | Self::NativeRoots { .. } => None,
        }
    }
}

/// Load Control trust roots and role identity for a new connection.
///
/// Trust roots and the in-memory certificate are reloaded on every call so CA updates and
/// same-SPKI certificate regeneration succeed without restart. When `expected_identity` is set,
/// a key with a different SPKI fingerprint is refused so a running process never carries prior
/// authorization onto another identity.
pub(crate) fn load_control_tls_material(
    material: &SessionMaterial,
    expected_identity: Option<&EndpointIdentity>,
) -> Result<ControlTlsMaterial, ControlTlsMaterialError> {
    let roots = load_control_root_store(&material.trust).map_err(ControlTlsMaterialError::Trust)?;
    let key = IdentityKey::read(&material.identity.key_path)
        .map_err(|error| ControlTlsMaterialError::Identity(error.to_string()))?;
    let identity = key.endpoint_identity();
    if let Some(expected) = expected_identity
        && expected != &identity
    {
        return Err(ControlTlsMaterialError::IdentityChanged {
            role: material.identity.role,
            expected: expected.clone(),
            found: identity,
        });
    }
    let credentials = key
        .tls_credentials(material.identity.role)
        .map_err(|error| ControlTlsMaterialError::Identity(error.to_string()))?;

    // Managed sessions are controlled links: TLS 1.3 with X25519MLKEM768 only.
    let mut client_config = crate::crypto::controlled_client_config_builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(credentials.cert_chain, credentials.private_key)
        .map_err(ControlTlsMaterialError::ClientAuth)?;
    client_config.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];
    // Never offer or fall back to HTTP/1.1.
    client_config.enable_sni = true;

    Ok(ControlTlsMaterial {
        client_config: Arc::new(client_config),
        server_name: material.control_hostname.clone(),
        identity,
    })
}

fn load_control_root_store(trust: &ControlTrust) -> Result<RootCertStore, TrustLoadError> {
    let mut roots = RootCertStore::empty();
    match trust {
        ControlTrust::System => {
            let native = rustls_native_certs::load_native_certs();
            let error_count = native.errors.len();
            let mut loaded = 0;
            for cert in native.certs {
                roots.add(cert).map_err(TrustLoadError::AddRoot)?;
                loaded += 1;
            }
            if loaded == 0 {
                return Err(TrustLoadError::NativeRoots {
                    errors: error_count,
                });
            }
        }
        ControlTrust::CaFile(path) => {
            let certs = load_certificate_chain(path)
                .map_err(|error| TrustLoadError::CaFile(error.to_string()))?;
            if certs.is_empty() {
                return Err(TrustLoadError::CaFile(format!(
                    "control CA file {} contained no certificates",
                    path.display()
                )));
            }
            for cert in certs {
                roots.add(cert).map_err(TrustLoadError::AddRoot)?;
            }
        }
    }
    Ok(roots)
}

impl ControlRoleIdentityMaterial {
    pub fn endpoint(key_path: PathBuf) -> Self {
        Self {
            role: IdentityRole::Endpoint,
            key_path,
        }
    }

    pub fn relay(key_path: PathBuf) -> Self {
        Self {
            role: IdentityRole::Relay,
            key_path,
        }
    }
}

#[cfg(test)]
mod tests {}
