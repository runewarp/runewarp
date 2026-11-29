use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use time::{Date, Duration, Month, OffsetDateTime};

use crate::cert_file_ops;
use crate::hostname::RelayHostname;

pub use crate::tls_material::{RELAY_CERT_FILENAME, RELAY_KEY_FILENAME};

/// RFC 5280 §4.1.2.5 GeneralizedTime value for a certificate with no well-defined expiration date.
const NO_EXPIRY_YEAR: i32 = 9999;

#[derive(Debug)]
pub enum RelayCertError {
    AlreadyExists { path: PathBuf },
    SameOutputPath { path: PathBuf },
    InspectFile { path: PathBuf, source: io::Error },
    CreateDirectory { path: PathBuf, source: io::Error },
    WriteFile { path: PathBuf, source: io::Error },
    Generate(rcgen::Error),
}

impl fmt::Display for RelayCertError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists { path } => write!(
                formatter,
                "refusing to overwrite existing file {}; remove both certificate and key files to rotate",
                path.display()
            ),
            Self::SameOutputPath { path } => write!(
                formatter,
                "certificate and key output paths must be distinct (got {})",
                path.display()
            ),
            Self::InspectFile { path, .. } => {
                write!(formatter, "failed to inspect {}", path.display())
            }
            Self::CreateDirectory { path, .. } => {
                write!(formatter, "failed to create {}", path.display())
            }
            Self::WriteFile { path, .. } => {
                write!(formatter, "failed to write {}", path.display())
            }
            Self::Generate(_) => formatter.write_str("failed to generate Relay certificate"),
        }
    }
}

impl std::error::Error for RelayCertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InspectFile { source, .. }
            | Self::CreateDirectory { source, .. }
            | Self::WriteFile { source, .. } => Some(source),
            Self::Generate(source) => Some(source),
            Self::AlreadyExists { .. } | Self::SameOutputPath { .. } => None,
        }
    }
}

impl From<rcgen::Error> for RelayCertError {
    fn from(source: rcgen::Error) -> Self {
        Self::Generate(source)
    }
}

/// Writes a self-signed ECDSA P-256 Relay certificate and private key for `hostname`.
///
/// The certificate carries `hostname` as its only DNS SAN, omits CA `basicConstraints`, and sets
/// `notAfter` to `99991231235959Z` (RFC 5280 §4.1.2.5). If either output path already exists, this
/// function fails without writing either file.
pub fn generate_self_signed_relay_certificate(
    cert_path: &Path,
    key_path: &Path,
    hostname: &RelayHostname,
) -> Result<(), RelayCertError> {
    if cert_path == key_path {
        return Err(RelayCertError::SameOutputPath {
            path: cert_path.to_path_buf(),
        });
    }

    ensure_absent(cert_path)?;
    ensure_absent(key_path)?;

    let not_before = OffsetDateTime::now_utc() - Duration::minutes(1);
    let mut params = CertificateParams::new(vec![hostname.as_str().to_owned()])?;
    params.is_ca = IsCa::NoCa;
    params.not_before = not_before;
    params.not_after = no_expiry_time();
    params
        .distinguished_name
        .push(DnType::CommonName, hostname.as_str().to_owned());
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;

    ensure_parent_directory(cert_path, 0o755)?;
    ensure_parent_directory(key_path, 0o700)?;

    write_new_file_with_mode(cert_path, cert.pem().as_bytes(), 0o644)?;
    if let Err(error) = write_new_file_with_mode(key_path, key.serialize_pem().as_bytes(), 0o600) {
        let _ = fs::remove_file(cert_path);
        return Err(error);
    }

    Ok(())
}

fn no_expiry_time() -> OffsetDateTime {
    Date::from_calendar_date(NO_EXPIRY_YEAR, Month::December, 31)
        .and_then(|date| date.with_hms(23, 59, 59))
        .map(|date_time| date_time.assume_utc())
        .expect("RFC 5280 no-expiry timestamp 9999-12-31T23:59:59Z is valid by construction")
}

fn ensure_absent(path: &Path) -> Result<(), RelayCertError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(RelayCertError::AlreadyExists {
            path: path.to_path_buf(),
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(RelayCertError::InspectFile {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn ensure_parent_directory(path: &Path, mode: u32) -> Result<(), RelayCertError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        cert_file_ops::create_directory(parent, mode).map_err(|source| {
            RelayCertError::CreateDirectory {
                path: parent.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn write_new_file_with_mode(path: &Path, contents: &[u8], mode: u32) -> Result<(), RelayCertError> {
    cert_file_ops::write_new_file_with_mode(path, contents, mode).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            RelayCertError::AlreadyExists {
                path: path.to_path_buf(),
            }
        } else {
            RelayCertError::WriteFile {
                path: path.to_path_buf(),
                source,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    use tempfile::tempdir;
    use x509_parser::extensions::GeneralName;
    use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
    use x509_parser::parse_x509_certificate;

    use super::{RelayCertError, generate_self_signed_relay_certificate};
    use crate::RelayHostname;
    use crate::tls_material::{
        load_certificate_chain, load_private_key, validate_relay_tls_material,
    };

    #[test]
    fn generates_p256_self_signed_end_entity_cert_with_no_expiry_and_san() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("runewarp/relay.crt");
        let key_path = dir.path().join("runewarp/relay.key");
        let hostname = RelayHostname::try_from("Relay.Example.Com.").unwrap();

        generate_self_signed_relay_certificate(&cert_path, &key_path, &hostname).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
                0o644
            );
            assert_eq!(
                fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let certs = load_certificate_chain(&cert_path).unwrap();
        assert_eq!(certs.len(), 1);
        let _key = load_private_key(&key_path).unwrap();
        validate_relay_tls_material(&cert_path, &key_path, hostname.as_str()).unwrap();

        let (_, parsed) = parse_x509_certificate(certs[0].as_ref()).unwrap();
        // ECDSA P-256 public key
        let spki = &parsed.tbs_certificate.subject_pki;
        assert_eq!(spki.algorithm.algorithm, OID_KEY_TYPE_EC_PUBLIC_KEY);
        assert_eq!(
            spki.algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok()),
            Some(OID_EC_P256)
        );
        // No CA basicConstraints
        assert!(parsed.basic_constraints().unwrap().is_none());
        // Only SAN is the normalized Relay hostname
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        let dns_names: Vec<&str> = san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some(*dns),
                _ => None,
            })
            .collect();
        assert_eq!(dns_names, vec!["relay.example.com"]);
        // RFC 5280 no-expiry notAfter = 9999-12-31T23:59:59Z
        let not_after = parsed.validity().not_after.to_datetime();
        assert_eq!(not_after.year(), 9999);
        assert_eq!(not_after.month(), time::Month::December);
        assert_eq!(not_after.day(), 31);
        assert_eq!(not_after.hour(), 23);
        assert_eq!(not_after.minute(), 59);
        assert_eq!(not_after.second(), 59);

        // Self-signed cert verifies as its own root with WebPkiServerVerifier.
        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        verifier
            .verify_server_cert(
                &certs[0],
                &[],
                &ServerName::try_from("relay.example.com".to_owned()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap();
    }

    #[test]
    fn refuses_to_overwrite_when_either_cert_or_key_already_exists() {
        let dir = tempdir().unwrap();
        let hostname = RelayHostname::try_from("relay.example.com").unwrap();

        // Existing cert only -> fails and does not create key.
        let cert_a = dir.path().join("a.crt");
        let key_a = dir.path().join("a.key");
        fs::write(&cert_a, "existing cert").unwrap();
        let err = generate_self_signed_relay_certificate(&cert_a, &key_a, &hostname).unwrap_err();
        assert!(matches!(err, RelayCertError::AlreadyExists { .. }));
        assert_eq!(fs::read_to_string(&cert_a).unwrap(), "existing cert");
        assert!(!key_a.exists());

        // Existing key only -> fails and does not create cert.
        let cert_b = dir.path().join("b.crt");
        let key_b = dir.path().join("b.key");
        fs::write(&key_b, "existing key").unwrap();
        let err = generate_self_signed_relay_certificate(&cert_b, &key_b, &hostname).unwrap_err();
        assert!(matches!(err, RelayCertError::AlreadyExists { .. }));
        assert_eq!(fs::read_to_string(&key_b).unwrap(), "existing key");
        assert!(!cert_b.exists());
    }

    #[test]
    fn refuses_identical_cert_and_key_paths() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("same.pem");
        let hostname = RelayHostname::try_from("relay.example.com").unwrap();
        let err = generate_self_signed_relay_certificate(&path, &path, &hostname).unwrap_err();
        assert!(matches!(err, RelayCertError::SameOutputPath { .. }));
        assert!(!path.exists());
    }
}
