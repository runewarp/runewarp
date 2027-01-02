use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::RootCertStore;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::hostname::normalize_public_hostname;
use crate::quic::QuicConfigError;

pub const RELAY_CERT_FILENAME: &str = "relay.crt";
pub const RELAY_KEY_FILENAME: &str = "relay.key";

#[derive(Debug)]
pub(crate) enum TlsMaterialError {
    ReadFile {
        path: PathBuf,
        source: io::Error,
    },
    MissingCertificate {
        path: PathBuf,
    },
    MissingPrivateKey {
        path: PathBuf,
    },
    ParsePem {
        path: PathBuf,
        source: PemError,
    },
    ParseX509 {
        path: PathBuf,
    },
    AddRootCertificate {
        path: PathBuf,
        source: rustls::Error,
    },
    InvalidCertificateHostname {
        cert_file: PathBuf,
        hostname: String,
    },
    MismatchedPrivateKey {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
    InvalidConfiguration(QuicConfigError),
}

impl fmt::Display for TlsMaterialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFile { path, .. } => {
                write!(formatter, "failed to read {}", path.display())
            }
            Self::MissingCertificate { path } => {
                write!(formatter, "no certificates found in {}", path.display())
            }
            Self::MissingPrivateKey { path } => {
                write!(formatter, "no private key found in {}", path.display())
            }
            Self::ParsePem { path, .. } => {
                write!(formatter, "failed to parse PEM in {}", path.display())
            }
            Self::ParseX509 { path } => {
                write!(formatter, "failed to parse X.509 DER in {}", path.display())
            }
            Self::AddRootCertificate { path, .. } => {
                write!(
                    formatter,
                    "failed to load root certificate from {}",
                    path.display()
                )
            }
            Self::InvalidCertificateHostname {
                cert_file,
                hostname,
            } => write!(
                formatter,
                "certificate {} is not valid for hostname `{hostname}`",
                cert_file.display()
            ),
            Self::MismatchedPrivateKey {
                cert_file,
                key_file,
            } => write!(
                formatter,
                "key-file {} does not match cert-file {}",
                key_file.display(),
                cert_file.display()
            ),
            Self::InvalidConfiguration(source) => write!(formatter, "{source}"),
        }
    }
}

impl std::error::Error for TlsMaterialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadFile { source, .. } => Some(source),
            Self::ParsePem { source, .. } => Some(source),
            Self::AddRootCertificate { source, .. } => Some(source),
            Self::InvalidConfiguration(source) => Some(source),
            Self::MissingCertificate { .. }
            | Self::MissingPrivateKey { .. }
            | Self::ParseX509 { .. }
            | Self::InvalidCertificateHostname { .. }
            | Self::MismatchedPrivateKey { .. } => None,
        }
    }
}

pub(crate) fn certificate_chain_from_pem(
    bytes: &[u8],
) -> Result<Vec<CertificateDer<'static>>, PemError> {
    CertificateDer::pem_slice_iter(bytes).collect()
}

pub(crate) fn private_key_from_pem(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, PemError> {
    PrivateKeyDer::from_pem_slice(bytes)
}

pub(crate) fn load_certificate_chain(
    path: &Path,
) -> Result<Vec<CertificateDer<'static>>, TlsMaterialError> {
    let bytes = fs::read(path).map_err(|source| TlsMaterialError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let certs =
        certificate_chain_from_pem(&bytes).map_err(|source| TlsMaterialError::ParsePem {
            path: path.to_path_buf(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsMaterialError::MissingCertificate {
            path: path.to_path_buf(),
        });
    }
    Ok(certs)
}

pub(crate) fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsMaterialError> {
    let bytes = fs::read(path).map_err(|source| TlsMaterialError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    match private_key_from_pem(&bytes) {
        Ok(private_key) => Ok(private_key),
        Err(PemError::NoItemsFound) => Err(TlsMaterialError::MissingPrivateKey {
            path: path.to_path_buf(),
        }),
        Err(source) => Err(TlsMaterialError::ParsePem {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Loads and validates a PEM trust bundle for Exclusive CA trust.
///
/// Every certificate in the bundle becomes a trust anchor whether or not it is a CA,
/// allowing both CA certificates and self-signed Relay end-entity certificates.
/// Empty, missing, unreadable, certificate-less, or malformed bundles fail closed.
pub(crate) fn validate_ca_bundle(path: &Path) -> Result<RootCertStore, TlsMaterialError> {
    let certs = load_certificate_chain(path)?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|source| TlsMaterialError::AddRootCertificate {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(roots)
}

fn validate_leaf_tls_material_with_sans(
    cert_file: &Path,
    key_file: &Path,
    required_hostnames: &[impl fmt::Display],
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        Vec<String>,
    ),
    TlsMaterialError,
> {
    let cert_chain = load_certificate_chain(cert_file)?;
    let private_key = load_private_key(key_file)?;
    crate::crypto::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), private_key.clone_key())
        .map_err(|source| match source {
            rustls::Error::InconsistentKeys(_) => TlsMaterialError::MismatchedPrivateKey {
                cert_file: cert_file.to_path_buf(),
                key_file: key_file.to_path_buf(),
            },
            other => TlsMaterialError::InvalidConfiguration(QuicConfigError::from(other)),
        })?;

    let (remainder, parsed_leaf) =
        parse_x509_certificate(cert_chain[0].as_ref()).map_err(|_| {
            TlsMaterialError::ParseX509 {
                path: cert_file.to_path_buf(),
            }
        })?;
    if !remainder.is_empty() {
        return Err(TlsMaterialError::ParseX509 {
            path: cert_file.to_path_buf(),
        });
    }

    let dns_sans: Vec<String> = parsed_leaf
        .subject_alternative_name()
        .map_err(|_| TlsMaterialError::ParseX509 {
            path: cert_file.to_path_buf(),
        })?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(normalize_public_hostname(dns)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for hostname in required_hostnames {
        let normalized = normalize_public_hostname(&hostname.to_string());
        if !dns_sans
            .iter()
            .any(|san| dns_san_matches_hostname(san, &normalized))
        {
            return Err(TlsMaterialError::InvalidCertificateHostname {
                cert_file: cert_file.to_path_buf(),
                hostname: normalized,
            });
        }
    }

    Ok((cert_chain, private_key, dns_sans))
}

/// Validates that `cert_file` and `key_file` hold a matching leaf certificate and private key,
/// and that the leaf's DNS SANs cover every hostname in `required_hostnames`.
///
/// Performs no chain, issuer, or CA verification so self-signed certificates and certificates
/// issued by any private or public CA work alike.
pub(crate) fn validate_leaf_tls_material(
    cert_file: &Path,
    key_file: &Path,
    required_hostnames: &[impl fmt::Display],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsMaterialError> {
    let (cert_chain, private_key, _) =
        validate_leaf_tls_material_with_sans(cert_file, key_file, required_hostnames)?;
    Ok((cert_chain, private_key))
}

/// A validated leaf certificate chain and its private key, loaded from PEM files and ready to
/// serve. Load it off the async worker: it reads both files.
#[derive(Clone)]
pub struct LeafTlsMaterial {
    key: Arc<CertifiedKey>,
    fingerprint: String,
    expires_at: Option<SystemTime>,
    dns_sans: Arc<[String]>,
}

impl fmt::Debug for LeafTlsMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeafTlsMaterial")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl LeafTlsMaterial {
    /// Read `cert_file` and `key_file` once and validate them as
    /// [`validate_leaf_tls_material`] does: a matching key, and a leaf whose DNS SANs cover
    /// every hostname in `required_hostnames`.
    pub(crate) fn load(
        cert_file: &Path,
        key_file: &Path,
        required_hostnames: &[impl fmt::Display],
    ) -> Result<Self, TlsMaterialError> {
        let (cert_chain, private_key, dns_sans) =
            validate_leaf_tls_material_with_sans(cert_file, key_file, required_hostnames)?;
        let fingerprint = Sha256::digest(cert_chain[0].as_ref())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let expires_at = leaf_expiry(&cert_chain[0]);
        let key = CertifiedKey::from_der(cert_chain, private_key, &crate::crypto::provider())
            .map_err(|source| TlsMaterialError::InvalidConfiguration(source.into()))?;
        Ok(Self {
            key: Arc::new(key),
            fingerprint,
            expires_at,
            dns_sans: dns_sans.into(),
        })
    }

    /// Lowercase hex SHA-256 of the leaf certificate's DER.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub(crate) fn expires_at(&self) -> Option<SystemTime> {
        self.expires_at
    }

    /// Whether `other` serves the same certificate chain.
    pub(crate) fn same_chain(&self, other: &Self) -> bool {
        self.key.cert == other.key.cert
    }

    /// Whether this leaf's DNS SANs cover `pattern`: exact names match an exact SAN or a
    /// covering single-label wildcard SAN; wildcard patterns require the identical wildcard SAN.
    pub(crate) fn covers_pattern(&self, pattern: &crate::PublicHostnamePattern) -> bool {
        match pattern {
            crate::PublicHostnamePattern::Exact(name) => self
                .dns_sans
                .iter()
                .any(|san| dns_san_matches_hostname(san, name.as_str())),
            crate::PublicHostnamePattern::Wildcard(parent) => self
                .dns_sans
                .iter()
                .any(|san| san.strip_prefix("*.") == Some(parent.as_str())),
        }
    }

    /// A TLS server config that always serves this certificate.
    pub(crate) fn server_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(Arc::clone(
                    &self.key,
                )))),
        )
    }
}

fn leaf_expiry(leaf: &CertificateDer<'_>) -> Option<SystemTime> {
    let (_, parsed) = parse_x509_certificate(leaf.as_ref()).ok()?;
    let seconds = u64::try_from(parsed.validity().not_after.timestamp()).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

/// Serves one manually configured certificate that a config reload can replace. Handshakes
/// that start after [`Self::replace`] get the new certificate; established connections keep
/// the one they negotiated.
#[derive(Debug)]
pub(crate) struct SwappableCertificate(RwLock<LeafTlsMaterial>);

impl SwappableCertificate {
    pub(crate) fn new(material: LeafTlsMaterial) -> Arc<Self> {
        Arc::new(Self(RwLock::new(material)))
    }

    pub(crate) fn current(&self) -> LeafTlsMaterial {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Serve `material` from now on and return what it replaced.
    pub(crate) fn replace(&self, material: LeafTlsMaterial) -> LeafTlsMaterial {
        let mut current = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut current, material)
    }
}

impl ResolvesServerCert for SwappableCertificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current().key)
    }
}

fn dns_san_matches_hostname(san: &str, hostname: &str) -> bool {
    if san == hostname {
        return true;
    }
    if let Some(suffix) = san.strip_prefix("*.") {
        // Standard single-label wildcard matching across at least two trailing labels.
        if suffix.contains('.')
            && let Some((first_label, host_suffix)) = hostname.split_once('.')
        {
            return !first_label.is_empty() && host_suffix == suffix;
        }
    }
    false
}

/// Validates a Relay leaf certificate and matching key for `relay_hostname` without CA verification.
pub(crate) fn validate_relay_tls_material(
    cert_file: &Path,
    key_file: &Path,
    relay_hostname: &str,
) -> Result<(), TlsMaterialError> {
    let required: Vec<&str> = if relay_hostname.is_empty() {
        Vec::new()
    } else {
        vec![relay_hostname]
    };
    let _ = validate_leaf_tls_material(cert_file, key_file, &required)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use tempfile::tempdir;

    use super::{
        LeafTlsMaterial, TlsMaterialError, validate_ca_bundle, validate_leaf_tls_material,
        validate_relay_tls_material,
    };
    use crate::PublicHostnamePattern;

    fn write_self_signed(
        dir: &std::path::Path,
        name: &str,
        sans: &[&str],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.is_ca = IsCa::NoCa;
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.join(format!("{name}.crt"));
        let key_path = dir.join(format!("{name}.key"));
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    #[test]
    fn leaf_validation_accepts_self_signed_and_ca_signed_certs_without_ca_bundle() {
        let dir = tempdir().unwrap();
        let (cert_path, key_path) = write_self_signed(dir.path(), "relay", &["relay.example.com"]);
        validate_relay_tls_material(&cert_path, &key_path, "Relay.Example.Com.").unwrap();

        // Also accepts a leaf signed by an unknown CA without any CA bundle on disk.
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec![
            "app.example.com".to_owned(),
            "api.example.com".to_owned(),
        ])
        .unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_cert_path = dir.path().join("service.crt");
        let leaf_key_path = dir.path().join("service.key");
        fs::write(&leaf_cert_path, leaf_cert.pem()).unwrap();
        fs::write(&leaf_key_path, leaf_key.serialize_pem()).unwrap();

        validate_leaf_tls_material(
            &leaf_cert_path,
            &leaf_key_path,
            &["app.example.com", "api.example.com"],
        )
        .unwrap();
    }

    #[test]
    fn leaf_validation_matches_single_label_wildcards_only() {
        let dir = tempdir().unwrap();
        let (cert_path, key_path) = write_self_signed(dir.path(), "wild", &["*.example.com"]);

        validate_leaf_tls_material(&cert_path, &key_path, &["app.example.com"]).unwrap();
        assert!(matches!(
            validate_leaf_tls_material(&cert_path, &key_path, &["example.com"]),
            Err(TlsMaterialError::InvalidCertificateHostname { .. })
        ));
        assert!(matches!(
            validate_leaf_tls_material(&cert_path, &key_path, &["a.b.example.com"]),
            Err(TlsMaterialError::InvalidCertificateHostname { .. })
        ));
    }

    #[test]
    fn leaf_validation_covers_wildcard_entries_only_with_the_identical_wildcard_san() {
        let dir = tempdir().unwrap();
        let (cert_path, key_path) =
            write_self_signed(dir.path(), "preview", &["*.preview.example.com"]);
        validate_leaf_tls_material(&cert_path, &key_path, &["*.preview.example.com"]).unwrap();

        for sans in [&["*.example.com"][..], &["app.preview.example.com"][..]] {
            let (cert_path, key_path) = write_self_signed(dir.path(), "narrow", sans);
            assert!(
                matches!(
                    validate_leaf_tls_material(&cert_path, &key_path, &["*.preview.example.com"]),
                    Err(TlsMaterialError::InvalidCertificateHostname { hostname, .. })
                        if hostname == "*.preview.example.com"
                ),
                "{sans:?}"
            );
        }
    }

    #[test]
    fn leaf_validation_rejects_mismatched_key_and_uncovered_hostname() {
        let dir = tempdir().unwrap();
        let (cert_a, _) = write_self_signed(dir.path(), "a", &["a.example.com"]);
        let (_, key_b) = write_self_signed(dir.path(), "b", &["b.example.com"]);

        let mismatch_err =
            validate_leaf_tls_material(&cert_a, &key_b, &["a.example.com"]).unwrap_err();
        assert!(matches!(
            mismatch_err,
            TlsMaterialError::MismatchedPrivateKey { .. }
        ));
        let rendered = mismatch_err.to_string();
        assert!(rendered.contains("does not match cert-file"), "{rendered}");
        assert!(
            rendered.contains(&key_b.display().to_string()),
            "{rendered}"
        );
        assert!(
            rendered.contains(&cert_a.display().to_string()),
            "{rendered}"
        );

        let (cert_single, key_single) =
            write_self_signed(dir.path(), "single", &["app.example.com"]);
        assert!(matches!(
            validate_leaf_tls_material(
                &cert_single,
                &key_single,
                &["app.example.com", "other.example.com"]
            ),
            Err(TlsMaterialError::InvalidCertificateHostname { hostname, .. })
                if hostname == "other.example.com"
        ));
    }

    #[test]
    fn ca_bundle_validation_accepts_self_signed_and_rejects_empty_or_invalid() {
        let dir = tempdir().unwrap();
        let (self_signed_cert, _) = write_self_signed(dir.path(), "relay", &["relay.example.com"]);
        validate_ca_bundle(&self_signed_cert).unwrap();

        let empty = dir.path().join("empty.crt");
        fs::write(&empty, "").unwrap();
        assert!(matches!(
            validate_ca_bundle(&empty),
            Err(TlsMaterialError::MissingCertificate { .. })
        ));

        let garbage = dir.path().join("garbage.crt");
        fs::write(
            &garbage,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(
            validate_ca_bundle(&garbage),
            Err(TlsMaterialError::AddRootCertificate { .. })
        ));

        assert!(matches!(
            validate_ca_bundle(&dir.path().join("missing.crt")),
            Err(TlsMaterialError::ReadFile { .. })
        ));
    }

    #[test]
    fn leaf_material_covers_exact_and_identical_wildcard_patterns() {
        let dir = tempdir().unwrap();
        let (cert, key) = write_self_signed(
            dir.path(),
            "mixed",
            &["App.Example.Test.", "*.preview.example.test"],
        );
        let material = LeafTlsMaterial::load(&cert, &key, &[] as &[&str]).unwrap();

        let pattern = |s: &str| PublicHostnamePattern::try_from(s).unwrap();
        assert!(material.covers_pattern(&pattern("app.example.test")));
        assert!(material.covers_pattern(&pattern("one.preview.example.test")));
        assert!(material.covers_pattern(&pattern("*.preview.example.test")));

        assert!(!material.covers_pattern(&pattern("other.example.test")));
        assert!(!material.covers_pattern(&pattern("preview.example.test")));
        assert!(!material.covers_pattern(&pattern("a.b.preview.example.test")));
        assert!(!material.covers_pattern(&pattern("*.example.test")));
        assert!(!material.covers_pattern(&pattern("*.sub.preview.example.test")));

        let (exact_only_cert, exact_only_key) =
            write_self_signed(dir.path(), "exact", &["one.preview.example.test"]);
        let exact_only =
            LeafTlsMaterial::load(&exact_only_cert, &exact_only_key, &[] as &[&str]).unwrap();
        assert!(exact_only.covers_pattern(&pattern("one.preview.example.test")));
        assert!(!exact_only.covers_pattern(&pattern("*.preview.example.test")));
    }
}
