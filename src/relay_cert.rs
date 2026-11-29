use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};

use crate::cert_file_ops;
use crate::hostname::normalize_public_hostname;
use crate::tls_material::{RELAY_CERT_FILENAME, RELAY_KEY_FILENAME};

pub const RELAY_CA_FILENAME: &str = "server-ca.crt";
pub const RELAY_CA_LIFETIME_DAYS: u64 = 3650;
pub const RELAY_CERT_LIFETIME_DAYS: u64 = 90;

const RELAY_STATE_DIR: &str = "state";
const RELAY_CA_KEY_FILENAME: &str = "server-ca.key";
const RELAY_HOSTNAME_FILENAME: &str = "server-hostname.txt";

pub struct ManualRelayCertificateState {
    pub hostname: String,
}

#[derive(Debug)]
pub enum RelayCertError {
    CreateDirectory { path: PathBuf, source: io::Error },
    ReadFile { path: PathBuf, source: io::Error },
    WriteFile { path: PathBuf, source: io::Error },
    Generate(rcgen::Error),
    ParseState(rcgen::Error),
}

impl fmt::Display for RelayCertError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateDirectory { path, .. } => {
                write!(formatter, "failed to create {}", path.display())
            }
            Self::ReadFile { path, .. } => {
                write!(formatter, "failed to read {}", path.display())
            }
            Self::WriteFile { path, .. } => {
                write!(formatter, "failed to write {}", path.display())
            }
            Self::Generate(_) => formatter.write_str("failed to generate server certificates"),
            Self::ParseState(_) => {
                formatter.write_str("failed to parse stored server certificate state")
            }
        }
    }
}

impl std::error::Error for RelayCertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CreateDirectory { source, .. }
            | Self::ReadFile { source, .. }
            | Self::WriteFile { source, .. } => Some(source),
            Self::Generate(source) | Self::ParseState(source) => Some(source),
        }
    }
}

impl From<rcgen::Error> for RelayCertError {
    fn from(source: rcgen::Error) -> Self {
        Self::Generate(source)
    }
}

pub fn initialize_manual_relay_certificate(
    directory: &Path,
    hostname: &str,
) -> Result<(), RelayCertError> {
    let hostname = normalize_public_hostname(hostname);
    let manual_state_directory = manual_state_directory(directory);
    create_directory(directory, 0o755)?;
    create_directory(&directory.join(RELAY_STATE_DIR), 0o700)?;
    create_directory(&manual_state_directory, 0o700)?;

    let generated = generate_manual_relay_cert_material(&hostname)?;
    write_new_file_with_mode(
        &directory.join(RELAY_CERT_FILENAME),
        generated.relay_cert_pem.as_bytes(),
        0o644,
    )?;
    write_new_file_with_mode(
        &directory.join(RELAY_KEY_FILENAME),
        generated.relay_key_pem.as_bytes(),
        0o600,
    )?;
    write_new_file_with_mode(
        &directory.join(RELAY_CA_FILENAME),
        generated.relay_ca_pem.as_bytes(),
        0o644,
    )?;
    write_new_file_with_mode(
        &manual_state_directory.join(RELAY_CA_KEY_FILENAME),
        generated.relay_ca_key_pem.as_bytes(),
        0o600,
    )?;
    write_new_file_with_mode(
        &manual_state_directory.join(RELAY_HOSTNAME_FILENAME),
        hostname.as_bytes(),
        0o644,
    )?;

    Ok(())
}

pub fn inspect_manual_relay_certificate(
    directory: &Path,
) -> Result<ManualRelayCertificateState, RelayCertError> {
    let cert_path = directory.join(RELAY_CERT_FILENAME);
    let key_path = directory.join(RELAY_KEY_FILENAME);
    let ca_path = directory.join(RELAY_CA_FILENAME);
    let ca_key_path = manual_state_directory(directory).join(RELAY_CA_KEY_FILENAME);

    let _ = fs::read_to_string(&cert_path).map_err(|source| RelayCertError::ReadFile {
        path: cert_path,
        source,
    })?;
    let _ = fs::read_to_string(&key_path).map_err(|source| RelayCertError::ReadFile {
        path: key_path,
        source,
    })?;
    let _ = fs::read_to_string(&ca_path).map_err(|source| RelayCertError::ReadFile {
        path: ca_path,
        source,
    })?;
    let _ = fs::read_to_string(&ca_key_path).map_err(|source| RelayCertError::ReadFile {
        path: ca_key_path,
        source,
    })?;
    let _ = load_manual_relay_ca_issuer(directory)?;

    Ok(ManualRelayCertificateState {
        hostname: load_stored_hostname(directory)?,
    })
}

pub fn renew_manual_relay_certificate(directory: &Path) -> Result<(), RelayCertError> {
    let hostname = load_stored_hostname(directory)?;
    let issuer = load_manual_relay_ca_issuer(directory)?;
    let generated = generate_relay_leaf_cert_material(&hostname, &issuer)?;

    replace_file_atomically_with_mode(
        &directory.join(RELAY_CERT_FILENAME),
        generated.relay_cert_pem.as_bytes(),
        0o644,
    )?;
    replace_file_atomically_with_mode(
        &directory.join(RELAY_KEY_FILENAME),
        generated.relay_key_pem.as_bytes(),
        0o600,
    )?;

    Ok(())
}

pub fn rotate_manual_relay_certificate_authority(
    directory: &Path,
    hostname: &str,
) -> Result<(), RelayCertError> {
    let hostname = normalize_public_hostname(hostname);
    let manual_state_directory = manual_state_directory(directory);
    let generated = generate_manual_relay_cert_material(&hostname)?;

    replace_file_atomically_with_mode(
        &directory.join(RELAY_CERT_FILENAME),
        generated.relay_cert_pem.as_bytes(),
        0o644,
    )?;
    replace_file_atomically_with_mode(
        &directory.join(RELAY_KEY_FILENAME),
        generated.relay_key_pem.as_bytes(),
        0o600,
    )?;
    replace_file_atomically_with_mode(
        &directory.join(RELAY_CA_FILENAME),
        generated.relay_ca_pem.as_bytes(),
        0o644,
    )?;
    replace_file_atomically_with_mode(
        &manual_state_directory.join(RELAY_CA_KEY_FILENAME),
        generated.relay_ca_key_pem.as_bytes(),
        0o600,
    )?;
    replace_file_atomically_with_mode(
        &manual_state_directory.join(RELAY_HOSTNAME_FILENAME),
        hostname.as_bytes(),
        0o644,
    )?;

    Ok(())
}

struct GeneratedRelayCertMaterial {
    relay_cert_pem: String,
    relay_key_pem: String,
    relay_ca_pem: String,
    relay_ca_key_pem: String,
}

fn generate_manual_relay_cert_material(
    hostname: &str,
) -> Result<GeneratedRelayCertMaterial, rcgen::Error> {
    let not_before = OffsetDateTime::now_utc() - Duration::minutes(1);

    let ca_params = relay_ca_params(not_before)?;
    let ca_key = KeyPair::generate()?;
    let ca_key_pem = ca_key.serialize_pem();
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_material = generate_relay_leaf_cert_material(hostname, &issuer)?;

    Ok(GeneratedRelayCertMaterial {
        relay_cert_pem: leaf_material.relay_cert_pem,
        relay_key_pem: leaf_material.relay_key_pem,
        relay_ca_pem: ca_cert.pem(),
        relay_ca_key_pem: ca_key_pem,
    })
}

struct GeneratedRelayLeafCertMaterial {
    relay_cert_pem: String,
    relay_key_pem: String,
}

fn generate_relay_leaf_cert_material(
    hostname: &str,
    issuer: &Issuer<'_, KeyPair>,
) -> Result<GeneratedRelayLeafCertMaterial, rcgen::Error> {
    let leaf_params =
        relay_leaf_params(hostname, OffsetDateTime::now_utc() - Duration::minutes(1))?;
    let leaf_key = KeyPair::generate()?;
    let leaf_key_pem = leaf_key.serialize_pem();
    let leaf_cert = leaf_params.signed_by(&leaf_key, issuer)?;

    Ok(GeneratedRelayLeafCertMaterial {
        relay_cert_pem: leaf_cert.pem(),
        relay_key_pem: leaf_key_pem,
    })
}

fn relay_ca_params(not_before: OffsetDateTime) -> Result<CertificateParams, rcgen::Error> {
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.not_before = not_before;
    ca_params.not_after = not_before + Duration::days(RELAY_CA_LIFETIME_DAYS as i64);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Runewarp Server CA");
    ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
    Ok(ca_params)
}

fn relay_leaf_params(
    hostname: &str,
    not_before: OffsetDateTime,
) -> Result<CertificateParams, rcgen::Error> {
    let mut leaf_params = CertificateParams::new(vec![hostname.to_owned()])?;
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_before + Duration::days(RELAY_CERT_LIFETIME_DAYS as i64);
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, hostname.to_owned());
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .key_usages
        .push(KeyUsagePurpose::DigitalSignature);
    leaf_params
        .key_usages
        .push(KeyUsagePurpose::KeyEncipherment);
    leaf_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    Ok(leaf_params)
}

fn manual_state_directory(directory: &Path) -> PathBuf {
    directory.join(RELAY_STATE_DIR)
}

fn load_stored_hostname(directory: &Path) -> Result<String, RelayCertError> {
    let path = manual_state_directory(directory).join(RELAY_HOSTNAME_FILENAME);
    let hostname = fs::read_to_string(&path).map_err(|source| RelayCertError::ReadFile {
        path: path.clone(),
        source,
    })?;
    Ok(normalize_public_hostname(hostname.trim()))
}

fn load_manual_relay_ca_issuer(
    directory: &Path,
) -> Result<Issuer<'static, KeyPair>, RelayCertError> {
    let path = manual_state_directory(directory).join(RELAY_CA_KEY_FILENAME);
    let relay_ca_key_pem =
        fs::read_to_string(&path).map_err(|source| RelayCertError::ReadFile {
            path: path.clone(),
            source,
        })?;
    let ca_key = KeyPair::from_pem(&relay_ca_key_pem).map_err(RelayCertError::ParseState)?;
    Ok(Issuer::new(
        relay_ca_params(OffsetDateTime::now_utc() - Duration::minutes(1))
            .map_err(RelayCertError::ParseState)?,
        ca_key,
    ))
}

fn write_new_file_with_mode(path: &Path, contents: &[u8], mode: u32) -> Result<(), RelayCertError> {
    cert_file_ops::write_new_file_with_mode(path, contents, mode).map_err(|source| {
        RelayCertError::WriteFile {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn replace_file_atomically_with_mode(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), RelayCertError> {
    cert_file_ops::replace_file_atomically_with_mode(path, contents, mode).map_err(|source| {
        RelayCertError::WriteFile {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn create_directory(path: &Path, mode: u32) -> Result<(), RelayCertError> {
    cert_file_ops::create_directory(path, mode).map_err(|source| RelayCertError::CreateDirectory {
        path: path.to_path_buf(),
        source,
    })
}
