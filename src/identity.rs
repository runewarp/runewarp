//! Participant identity keys for Endpoints and Relays.
//!
//! An identity is one ECDSA P-256 private key stored as unencrypted PKCS#8 PEM. The identity
//! fingerprint is SHA-256 over the key's DER SubjectPublicKeyInfo (SPKI), always encoded with the
//! uncompressed point. Certificates are built in memory from the key whenever a TLS peer needs one;
//! they are containers for the public key and carry no other meaning.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ED25519, PublicKeyData,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
use x509_parser::parse_x509_certificate;

use crate::cert_file_ops;

/// Default Endpoint identity key filename inside the Runewarp XDG data directory.
pub const IDENTITY_KEY_FILENAME: &str = "identity.key";

/// Default managed Relay identity key filename inside the Runewarp XDG data directory.
pub const RELAY_IDENTITY_KEY_FILENAME: &str = "relay-identity.key";

const IDENTITY_KEY_MODE: u32 = 0o600;
const PKCS8_PEM_LABEL: &str = "PRIVATE KEY";
/// RFC 5280 GeneralizedTime value for a certificate with no well-defined expiration.
const NO_EXPIRY_YEAR: i32 = 9999;
const UNCOMPRESSED_P256_POINT_LEN: usize = 65;
const UNCOMPRESSED_POINT_TAG: u8 = 0x04;

/// SHA-256 fingerprint of a participant's DER SubjectPublicKeyInfo.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EndpointIdentity([u8; 32]);

impl EndpointIdentity {
    pub fn from_subject_public_key_info(subject_public_key_info: &[u8]) -> Self {
        Self(spki_fingerprint(subject_public_key_info))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Short unambiguous comparison fingerprint showing the `rw1` prefix, first 8 Bech32m data
    /// characters, and last 8 characters (including the 6-character checksum) of the full identity.
    pub fn comparison_fingerprint(&self) -> String {
        let full = self.to_string();
        format!("{}...{}", &full[..11], &full[full.len() - 8..])
    }
}

impl fmt::Display for EndpointIdentity {
    /// Writes the canonical identity text form, `rw1` and 58 lowercase Bech32m characters.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_identity_text(formatter, &self.0)
    }
}

impl FromStr for EndpointIdentity {
    type Err = ParseEndpointIdentityError;

    /// Parses only the canonical identity text form: `rw1` and 58 lowercase Bech32m characters.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_identity_text(value)
            .map(Self)
            .map_err(ParseEndpointIdentityError::from)
    }
}

/// Why a value is not the canonical `rw1` identity text form.
#[derive(Debug)]
pub enum ParseEndpointIdentityError {
    MissingPrefix,
    WrongLength,
    InvalidCharacter,
    BadChecksum,
    NonZeroPadding,
}

impl From<IdentityTextError> for ParseEndpointIdentityError {
    fn from(error: IdentityTextError) -> Self {
        match error {
            IdentityTextError::MissingPrefix => Self::MissingPrefix,
            IdentityTextError::WrongLength => Self::WrongLength,
            IdentityTextError::InvalidCharacter => Self::InvalidCharacter,
            IdentityTextError::BadChecksum => Self::BadChecksum,
            IdentityTextError::NonZeroPadding => Self::NonZeroPadding,
        }
    }
}

impl fmt::Display for ParseEndpointIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = match self {
            Self::MissingPrefix => IdentityTextError::MissingPrefix,
            Self::WrongLength => IdentityTextError::WrongLength,
            Self::InvalidCharacter => IdentityTextError::InvalidCharacter,
            Self::BadChecksum => IdentityTextError::BadChecksum,
            Self::NonZeroPadding => IdentityTextError::NonZeroPadding,
        };
        write_identity_text_error(formatter, "endpoint", error)
    }
}

impl std::error::Error for ParseEndpointIdentityError {}

/// Role whose in-memory certificate is built from an identity key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityRole {
    Endpoint,
    Relay,
}

impl IdentityRole {
    fn subject_alt_name(self) -> &'static str {
        match self {
            Self::Endpoint => "runewarp-endpoint",
            Self::Relay => "runewarp-relay",
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Endpoint => "endpoint",
            Self::Relay => "relay",
        }
    }
}

/// Actionable diagnostic when a running Managed process observes a different identity key on disk.
pub(crate) fn format_identity_change_error(
    role: IdentityRole,
    expected: &EndpointIdentity,
    found: &EndpointIdentity,
) -> String {
    format!(
        "managed {} identity fingerprint changed from {expected} to {found}; restart the process to use a new identity",
        role.as_str()
    )
}

/// A loaded or generated ECDSA P-256 identity key.
pub struct IdentityKey {
    key_pair: KeyPair,
    subject_public_key_info: Vec<u8>,
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityKey")
            .field("fingerprint", &self.endpoint_identity().to_string())
            .finish_non_exhaustive()
    }
}

/// TLS certificate chain and private key derived from one identity key.
pub struct IdentityTlsCredentials {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
}

impl IdentityKey {
    /// Generate a new P-256 identity key.
    pub fn generate() -> Result<Self, IdentityKeyError> {
        let key_pair =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(IdentityKeyError::Generate)?;
        Ok(Self::from_key_pair(key_pair))
    }

    /// Parse an identity key from its PEM file contents.
    pub fn from_pem(pem: &str) -> Result<Self, IdentityKeyError> {
        let labels = pem_begin_labels(pem);
        let label = match labels.as_slice() {
            [] => return Err(IdentityKeyError::NotPem),
            [label] => *label,
            _ => return Err(IdentityKeyError::MultiplePemBlocks),
        };
        match label {
            PKCS8_PEM_LABEL => {}
            "EC PRIVATE KEY" => return Err(IdentityKeyError::Sec1),
            "ENCRYPTED PRIVATE KEY" => return Err(IdentityKeyError::Encrypted),
            other => return Err(IdentityKeyError::UnsupportedPemLabel(other.to_owned())),
        }
        let pkcs8 = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| IdentityKeyError::InvalidPkcs8)?;
        // Classify by the PKCS#8 algorithm identifier first, so every non-P-256 key (such as
        // P-521) gets the algorithm error whether or not the signer backend could load it.
        check_pkcs8_algorithm(pkcs8.secret_pkcs8_der())?;
        let key_pair = KeyPair::try_from(&PrivateKeyDer::Pkcs8(pkcs8))
            .map_err(|_| IdentityKeyError::InvalidPkcs8)?;
        if key_pair.algorithm() == &PKCS_ECDSA_P256_SHA256 {
            Ok(Self::from_key_pair(key_pair))
        } else if key_pair.algorithm() == &PKCS_ED25519 {
            Err(IdentityKeyError::Ed25519)
        } else {
            Err(IdentityKeyError::UnsupportedAlgorithm)
        }
    }

    /// Read and validate the identity key at `path`.
    pub fn read(path: &Path) -> Result<Self, IdentityKeyFileError> {
        let pem = fs::read_to_string(path).map_err(|source| IdentityKeyFileError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_pem(&pem).map_err(|source| IdentityKeyFileError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// PKCS#8 PEM encoding of the private key.
    pub fn to_pem(&self) -> String {
        self.key_pair.serialize_pem()
    }

    /// Canonical DER SubjectPublicKeyInfo with the uncompressed point.
    pub fn subject_public_key_info(&self) -> &[u8] {
        &self.subject_public_key_info
    }

    pub fn endpoint_identity(&self) -> EndpointIdentity {
        EndpointIdentity::from_subject_public_key_info(&self.subject_public_key_info)
    }

    pub fn relay_identity(&self) -> crate::RelayIdentity {
        crate::RelayIdentity::from_subject_public_key_info(&self.subject_public_key_info)
    }

    /// Sign `message` with ECDSA P-256 SHA-256, returning the 64-byte fixed `(r || s)` signature.
    pub fn sign_p256_sha256(&self, message: &[u8]) -> Result<Vec<u8>, IdentityKeyError> {
        use std::sync::atomic::{Ordering, compiler_fence};

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

        struct ZeroizingDer(Vec<u8>);
        impl Drop for ZeroizingDer {
            fn drop(&mut self) {
                self.0.fill(0);
                compiler_fence(Ordering::SeqCst);
            }
        }

        let pkcs8_der = ZeroizingDer(self.key_pair.serialize_der());
        let signing_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der.0)
            .map_err(|_| IdentityKeyError::Sign)?;
        let rng = SystemRandom::new();
        let signature = signing_key
            .sign(&rng, message)
            .map_err(|_| IdentityKeyError::Sign)?;
        Ok(signature.as_ref().to_vec())
    }

    /// Build an in-memory self-signed certificate for `role` and pair it with the private key.
    ///
    /// The certificate's serial is unspecified and its signature and bytes change on every build.
    /// Only its SPKI is meaningful.
    pub fn tls_credentials(
        &self,
        role: IdentityRole,
    ) -> Result<IdentityTlsCredentials, IdentityKeyError> {
        let certificate = self.certificate(role)?;
        Ok(IdentityTlsCredentials {
            cert_chain: vec![certificate],
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.key_pair.serialize_der(),
            )),
        })
    }

    fn certificate(&self, role: IdentityRole) -> Result<CertificateDer<'static>, IdentityKeyError> {
        Ok(self.rcgen_certificate(role)?.der().clone())
    }

    fn rcgen_certificate(
        &self,
        role: IdentityRole,
    ) -> Result<rcgen::Certificate, IdentityKeyError> {
        let mut params = CertificateParams::new(vec![role.subject_alt_name().to_owned()])
            .map_err(IdentityKeyError::Certificate)?;
        params.not_before = OffsetDateTime::UNIX_EPOCH;
        params.not_after = no_expiry_time();
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .self_signed(&self.key_pair)
            .map_err(IdentityKeyError::Certificate)
    }

    fn from_key_pair(key_pair: KeyPair) -> Self {
        let subject_public_key_info = key_pair.subject_public_key_info();
        Self {
            key_pair,
            subject_public_key_info,
        }
    }
}

/// Accept only an `id-ecPublicKey` PKCS#8 key on the P-256 curve.
fn check_pkcs8_algorithm(der: &[u8]) -> Result<(), IdentityKeyError> {
    use x509_parser::asn1_rs::{FromDer, Sequence};
    use x509_parser::oid_registry::OID_SIG_ED25519;
    use x509_parser::x509::AlgorithmIdentifier;

    let (_, private_key_info) =
        Sequence::from_der(der).map_err(|_| IdentityKeyError::InvalidPkcs8)?;
    let (rest, _version) = u32::from_der(private_key_info.content.as_ref())
        .map_err(|_| IdentityKeyError::InvalidPkcs8)?;
    let (_, algorithm) =
        AlgorithmIdentifier::from_der(rest).map_err(|_| IdentityKeyError::InvalidPkcs8)?;
    if algorithm.algorithm == OID_SIG_ED25519 {
        return Err(IdentityKeyError::Ed25519);
    }
    let is_p256 = algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.as_oid().ok())
            .is_some_and(|curve| curve == OID_EC_P256);
    if is_p256 {
        Ok(())
    } else {
        Err(IdentityKeyError::UnsupportedAlgorithm)
    }
}

fn no_expiry_time() -> OffsetDateTime {
    time::Date::from_calendar_date(NO_EXPIRY_YEAR, time::Month::December, 31)
        .and_then(|date| date.with_hms(23, 59, 59))
        .map(|date_time| date_time.assume_utc())
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Why an identity key is rejected.
#[derive(Debug)]
pub enum IdentityKeyError {
    NotPem,
    MultiplePemBlocks,
    Sec1,
    Encrypted,
    UnsupportedPemLabel(String),
    InvalidPkcs8,
    Ed25519,
    UnsupportedAlgorithm,
    Generate(rcgen::Error),
    Certificate(rcgen::Error),
    Sign,
}

impl fmt::Display for IdentityKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPem => formatter.write_str(
                "identity key must be an unencrypted PKCS#8 PEM file with one `PRIVATE KEY` block",
            ),
            Self::MultiplePemBlocks => formatter
                .write_str("identity key file must contain exactly one PEM block (`PRIVATE KEY`)"),
            Self::Sec1 => formatter.write_str(
                "identity key is SEC1 (`EC PRIVATE KEY`); convert it to PKCS#8 without changing \
                 the key with `openssl pkcs8 -topk8 -nocrypt -in <old> -out <new>`",
            ),
            Self::Encrypted => {
                formatter.write_str("identity key is encrypted; passphrases are not supported")
            }
            Self::UnsupportedPemLabel(label) => write!(
                formatter,
                "identity key has unsupported PEM block `{label}`; expected unencrypted PKCS#8 \
                 `PRIVATE KEY`"
            ),
            Self::InvalidPkcs8 => formatter.write_str("identity key is not a valid PKCS#8 key"),
            Self::Ed25519 => formatter.write_str(
                "identity key is Ed25519, which is no longer supported; replace it with an ECDSA \
                 P-256 key (for an Endpoint, run `runewarp identity rotate --identity-key <path>`)",
            ),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("identity key must be ECDSA P-256 (prime256v1)")
            }
            Self::Generate(_) => formatter.write_str("failed to generate an identity key"),
            Self::Certificate(_) => {
                formatter.write_str("failed to build an identity certificate from the key")
            }
            Self::Sign => formatter.write_str("failed to sign payload with identity key"),
        }
    }
}

impl std::error::Error for IdentityKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Generate(source) | Self::Certificate(source) => Some(source),
            _ => None,
        }
    }
}

/// Failure reading, writing or validating an identity key file.
#[derive(Debug)]
pub enum IdentityKeyFileError {
    Read {
        path: PathBuf,
        source: io::Error,
    },
    Write {
        path: PathBuf,
        source: io::Error,
    },
    Parse {
        path: PathBuf,
        source: IdentityKeyError,
    },
    /// `init` found a file it will not overwrite.
    InvalidExisting {
        path: PathBuf,
        source: Box<IdentityKeyFileError>,
    },
    /// `rotate` found no key to replace.
    Missing {
        path: PathBuf,
    },
    Generate(IdentityKeyError),
}

impl fmt::Display for IdentityKeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(formatter, "failed to read {}: {source}", path.display())
            }
            Self::Write { path, source } => {
                write!(formatter, "failed to write {}: {source}", path.display())
            }
            Self::Parse { path, source } => write!(formatter, "{}: {source}", path.display()),
            Self::InvalidExisting { path, source } => write!(
                formatter,
                "refusing to overwrite existing identity key {}: {source}. Repair or remove it, \
                 or run `runewarp identity rotate` to replace it",
                path.display()
            ),
            Self::Missing { path } => write!(
                formatter,
                "no identity key at {}; run `runewarp identity init` first",
                path.display()
            ),
            Self::Generate(source) => write!(formatter, "{source}"),
        }
    }
}

impl std::error::Error for IdentityKeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::Write { source, .. } => Some(source),
            Self::Parse { source, .. } => Some(source),
            Self::InvalidExisting { source, .. } => Some(source.as_ref()),
            Self::Generate(source) => Some(source),
            Self::Missing { .. } => None,
        }
    }
}

/// Outcome of [`init_identity_key`].
#[derive(Debug)]
pub enum IdentityKeyInit {
    Created(EndpointIdentity),
    Existing(EndpointIdentity),
}

/// Create a new identity key at `path` with mode 0600, or keep an existing valid key.
///
/// An existing file that is unreadable or not a valid identity key is never overwritten.
pub fn init_identity_key(path: &Path) -> Result<IdentityKeyInit, IdentityKeyFileError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return IdentityKey::read(path)
                .map(|key| IdentityKeyInit::Existing(key.endpoint_identity()))
                .map_err(|source| IdentityKeyFileError::InvalidExisting {
                    path: path.to_path_buf(),
                    source: Box::new(source),
                });
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(IdentityKeyFileError::InvalidExisting {
                path: path.to_path_buf(),
                source: Box::new(IdentityKeyFileError::Read {
                    path: path.to_path_buf(),
                    source,
                }),
            });
        }
    }

    let key = IdentityKey::generate().map_err(IdentityKeyFileError::Generate)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        cert_file_ops::create_directory(parent, 0o700).map_err(|source| {
            IdentityKeyFileError::Write {
                path: parent.to_path_buf(),
                source,
            }
        })?;
    }
    cert_file_ops::write_new_file_with_mode(path, key.to_pem().as_bytes(), IDENTITY_KEY_MODE)
        .map_err(|source| IdentityKeyFileError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(IdentityKeyInit::Created(key.endpoint_identity()))
}

/// Atomically replace the identity key at `path` with a new P-256 key.
///
/// The existing file must exist but need not be a valid key, so unsupported keys can be replaced.
pub fn rotate_identity_key(path: &Path) -> Result<EndpointIdentity, IdentityKeyFileError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(IdentityKeyFileError::Missing {
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(IdentityKeyFileError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    let key = IdentityKey::generate().map_err(IdentityKeyFileError::Generate)?;
    cert_file_ops::replace_file_atomically_with_mode(
        path,
        key.to_pem().as_bytes(),
        IDENTITY_KEY_MODE,
    )
    .map_err(|source| IdentityKeyFileError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(key.endpoint_identity())
}

/// Test fixture: a generated key with its in-memory Endpoint identity certificate, both as PEM.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct GeneratedEndpointIdentity {
    pub private_key_pem: String,
    pub certificate_pem: String,
    pub endpoint_identity: EndpointIdentity,
}

#[cfg(test)]
pub(crate) fn generate_endpoint_identity() -> Result<GeneratedEndpointIdentity, IdentityKeyError> {
    let key = IdentityKey::generate()?;
    Ok(GeneratedEndpointIdentity {
        private_key_pem: key.to_pem(),
        certificate_pem: key.rcgen_certificate(IdentityRole::Endpoint)?.pem(),
        endpoint_identity: key.endpoint_identity(),
    })
}

/// Why a peer certificate is not an acceptable identity container.
#[derive(Debug, Eq, PartialEq)]
pub enum PeerIdentityError {
    ParseCertificate,
    UnsupportedAlgorithm,
    NonCanonicalPoint,
}

impl fmt::Display for PeerIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseCertificate => formatter.write_str("certificate is not valid X.509 DER"),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("identity public key must be ECDSA P-256")
            }
            Self::NonCanonicalPoint => formatter
                .write_str("identity public key must use the uncompressed P-256 point encoding"),
        }
    }
}

impl std::error::Error for PeerIdentityError {}

/// Pinned identity of a peer certificate, enforcing the P-256 uncompressed-SPKI policy.
///
/// Only the SPKI is read. Issuer, validity, extensions and signature carry no meaning.
pub fn endpoint_identity_from_certificate_der(
    certificate_der: &[u8],
) -> Result<EndpointIdentity, PeerIdentityError> {
    let (remainder, certificate) =
        parse_x509_certificate(certificate_der).map_err(|_| PeerIdentityError::ParseCertificate)?;
    if !remainder.is_empty() {
        return Err(PeerIdentityError::ParseCertificate);
    }
    let spki = &certificate.tbs_certificate.subject_pki;
    let is_p256 = spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.as_oid().ok())
            .is_some_and(|curve| curve == OID_EC_P256);
    if !is_p256 {
        return Err(PeerIdentityError::UnsupportedAlgorithm);
    }
    let point = spki.subject_public_key.data.as_ref();
    if point.len() != UNCOMPRESSED_P256_POINT_LEN || point[0] != UNCOMPRESSED_POINT_TAG {
        return Err(PeerIdentityError::NonCanonicalPoint);
    }
    Ok(EndpointIdentity::from_subject_public_key_info(spki.raw))
}

pub(crate) fn spki_fingerprint(subject_public_key_info: &[u8]) -> [u8; 32] {
    let fingerprint = Sha256::digest(subject_public_key_info);
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&fingerprint);
    bytes
}

/// Prefix of the canonical identity text form: human-readable part `rw` and the Bech32 separator.
///
/// The whole value is `rw1` followed by 58 lowercase Bech32m characters (52 data characters for
/// the 32-byte SPKI SHA-256 fingerprint, then a 6-character checksum), 61 in all. The prefix tells
/// a public key fingerprint apart from other values. It names a key; it is not a logical Relay or
/// Endpoint ID and grants no authorization. The value fits in a DNS label and selects whole with
/// one double-click, and the checksum catches typos. See ADR 0018.
pub(crate) const IDENTITY_TEXT_PREFIX: &str = "rw1";

const IDENTITY_TEXT_LEN: usize = 61;

const IDENTITY_TEXT_HRP: Hrp = Hrp::parse_unchecked("rw");

/// Lowercase Bech32 alphabet, from BIP 173.
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub(crate) fn write_identity_text(
    formatter: &mut fmt::Formatter<'_>,
    bytes: &[u8; 32],
) -> fmt::Result {
    // Encoding only fails for values longer than Bech32m allows, which 32 bytes never are.
    bech32::encode_lower_to_fmt::<Bech32m, _>(formatter, IDENTITY_TEXT_HRP, bytes)
        .map_err(|_| fmt::Error)
}

/// Why a value is not the canonical identity text form. Both identity roles share these kinds
/// and their messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdentityTextError {
    MissingPrefix,
    WrongLength,
    InvalidCharacter,
    BadChecksum,
    NonZeroPadding,
}

/// Parses the canonical identity text form, matched against the entire value. There is no
/// trimming, case folding or legacy alias.
///
/// The checks run in a fixed order so every implementation reports the same error kind (see
/// `tests/fixtures/identity/vectors.json`): exactly 61 characters, then the `rw1` prefix, then the
/// lowercase Bech32 charset, then the Bech32m checksum, then zero padding bits, then a 32-byte
/// payload. Every kind but the checksum is settled before the `bech32` crate runs, since the crate
/// accepts uppercase and splits on the last `1`.
pub(crate) fn parse_identity_text(value: &str) -> Result<[u8; 32], IdentityTextError> {
    if value.chars().count() != IDENTITY_TEXT_LEN {
        return Err(IdentityTextError::WrongLength);
    }
    let Some(data) = value.strip_prefix(IDENTITY_TEXT_PREFIX) else {
        return Err(IdentityTextError::MissingPrefix);
    };
    if !data
        .bytes()
        .all(|character| BECH32_CHARSET.contains(&character))
    {
        return Err(IdentityTextError::InvalidCharacter);
    }
    let checked =
        CheckedHrpstring::new::<Bech32m>(value).map_err(|_| IdentityTextError::BadChecksum)?;
    // 52 data characters carry 260 bits: 32 bytes and 4 padding bits, which must be zero. The
    // crate names this BIP 173 rule after segwit, but the rule itself is generic.
    checked
        .validate_segwit_padding()
        .map_err(|_| IdentityTextError::NonZeroPadding)?;
    let mut payload = checked.byte_iter();
    let mut bytes = [0_u8; 32];
    for byte in &mut bytes {
        *byte = payload.next().ok_or(IdentityTextError::WrongLength)?;
    }
    if payload.next().is_some() {
        return Err(IdentityTextError::WrongLength);
    }
    Ok(bytes)
}

pub(crate) fn write_identity_text_error(
    formatter: &mut fmt::Formatter<'_>,
    role: &str,
    error: IdentityTextError,
) -> fmt::Result {
    match error {
        IdentityTextError::MissingPrefix => write!(
            formatter,
            "{role} identity must start with `{IDENTITY_TEXT_PREFIX}`"
        ),
        IdentityTextError::WrongLength => write!(
            formatter,
            "{role} identity must be `{IDENTITY_TEXT_PREFIX}` followed by 58 lowercase Bech32m characters, 61 in all"
        ),
        IdentityTextError::InvalidCharacter => write!(
            formatter,
            "{role} identity must use only lowercase Bech32 characters after `{IDENTITY_TEXT_PREFIX}`"
        ),
        IdentityTextError::BadChecksum => write!(
            formatter,
            "{role} identity has a bad `{IDENTITY_TEXT_PREFIX}` checksum; check it for typos"
        ),
        IdentityTextError::NonZeroPadding => write!(
            formatter,
            "{role} identity is not a canonical `{IDENTITY_TEXT_PREFIX}` value: its padding bits are not zero"
        ),
    }
}

/// Labels of every `-----BEGIN <label>-----` line in `pem`.
fn pem_begin_labels(pem: &str) -> Vec<&str> {
    pem.lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("-----BEGIN ")
                .and_then(|rest| rest.strip_suffix("-----"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384, PKCS_ED25519};

    use super::{
        EndpointIdentity, IdentityKey, IdentityKeyError, IdentityRole, PeerIdentityError,
        endpoint_identity_from_certificate_der,
    };

    #[test]
    fn parses_canonical_endpoint_identities() {
        let identity = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"
            .parse::<EndpointIdentity>()
            .unwrap();

        assert_eq!(
            identity.to_string(),
            "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"
        );
    }

    #[test]
    fn rejects_non_canonical_endpoint_identities() {
        for value in [
            // v0.3 form, uppercase and one changed character.
            "rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "RW1QQGJYV6Y24N80ZYE42AUEH0WLUQPZG3NG32KVAUGNX4THNXAAMLSCT38MD",
            "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38me",
        ] {
            assert!(value.parse::<EndpointIdentity>().is_err(), "{value}");
        }
    }

    #[test]
    fn generated_keys_round_trip_through_pem_with_the_same_identity() {
        let key = IdentityKey::generate().unwrap();
        let reloaded = IdentityKey::from_pem(&key.to_pem()).unwrap();

        assert_eq!(reloaded.endpoint_identity(), key.endpoint_identity());
        assert_eq!(key.subject_public_key_info()[..].len(), 91);
    }

    #[test]
    fn non_p256_pkcs8_keys_are_rejected_with_specific_errors() {
        let ed25519 = KeyPair::generate_for(&PKCS_ED25519)
            .unwrap()
            .serialize_pem();
        let p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .unwrap()
            .serialize_pem();

        assert!(matches!(
            IdentityKey::from_pem(&ed25519),
            Err(IdentityKeyError::Ed25519)
        ));
        assert!(matches!(
            IdentityKey::from_pem(&p384),
            Err(IdentityKeyError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn in_memory_certificates_carry_the_key_identity() {
        let key = IdentityKey::generate().unwrap();
        for role in [IdentityRole::Endpoint, IdentityRole::Relay] {
            let credentials = key.tls_credentials(role).unwrap();
            let identity =
                endpoint_identity_from_certificate_der(credentials.cert_chain[0].as_ref()).unwrap();
            assert_eq!(identity, key.endpoint_identity());
        }
    }

    #[test]
    fn in_memory_certificates_use_v03_role_sans() {
        use x509_parser::extensions::GeneralName;

        let key = IdentityKey::generate().unwrap();
        for (role, expected_san) in [
            (IdentityRole::Endpoint, "runewarp-endpoint"),
            (IdentityRole::Relay, "runewarp-relay"),
        ] {
            let credentials = key.tls_credentials(role).unwrap();
            let (_, cert) =
                x509_parser::parse_x509_certificate(credentials.cert_chain[0].as_ref()).unwrap();
            let san = cert.subject_alternative_name().unwrap().unwrap();
            let dns_names: Vec<&str> = san
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(*dns),
                    _ => None,
                })
                .collect();
            assert_eq!(dns_names, vec![expected_san]);
        }
    }

    #[test]
    fn identity_error_messages_reference_v03_commands() {
        let path = std::path::PathBuf::from("identity.key");
        assert!(
            IdentityKeyError::Ed25519
                .to_string()
                .contains("runewarp identity rotate")
        );
        assert!(
            super::IdentityKeyFileError::Missing { path: path.clone() }
                .to_string()
                .contains("runewarp identity init")
        );
        assert!(
            super::IdentityKeyFileError::InvalidExisting {
                path: path.clone(),
                source: Box::new(super::IdentityKeyFileError::Parse {
                    path,
                    source: IdentityKeyError::NotPem,
                }),
            }
            .to_string()
            .contains("runewarp identity rotate")
        );
    }

    #[test]
    fn peer_certificates_with_other_algorithms_are_rejected() {
        for algorithm in [&PKCS_ED25519, &PKCS_ECDSA_P384_SHA384] {
            let key = KeyPair::generate_for(algorithm).unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["peer".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            assert_eq!(
                endpoint_identity_from_certificate_der(certificate.der()),
                Err(PeerIdentityError::UnsupportedAlgorithm)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_keys_are_private_and_loose_keys_still_load() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("endpoint.key");
        let super::IdentityKeyInit::Created(_) = super::init_identity_key(&path).unwrap() else {
            panic!("a new key must be created");
        };
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
            0
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        IdentityKey::read(&path).unwrap();
    }

    #[test]
    fn comparison_fingerprint_matches_prefix_and_checksum_suffix_of_full_identity() {
        let identity = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"
            .parse::<EndpointIdentity>()
            .unwrap();
        assert_eq!(identity.comparison_fingerprint(), "rw1qqgjyv6y...lsct38md");
    }

    #[test]
    fn identity_key_signs_p256_sha256_verified_independently_from_spki() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
        use x509_parser::asn1_rs::FromDer;
        use x509_parser::x509::SubjectPublicKeyInfo;

        let key = IdentityKey::generate().unwrap();
        let message = b"runewarp-enrollment-proof-v1\ntest-payload";
        let signature = key.sign_p256_sha256(message).unwrap();
        assert_eq!(signature.len(), 64);

        let (rem, spki) = SubjectPublicKeyInfo::from_der(key.subject_public_key_info()).unwrap();
        assert!(rem.is_empty());
        let public_key = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_FIXED,
            spki.subject_public_key.data.as_ref(),
        );
        public_key.verify(message, &signature).unwrap();
        assert!(public_key.verify(b"tampered", &signature).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn endpoint_identities_round_trip_through_the_canonical_form(
            bytes in proptest::array::uniform32(any::<u8>()),
        ) {
            let encoded = EndpointIdentity(bytes).to_string();

            prop_assert_eq!(encoded.len(), 61);
            prop_assert!(encoded.starts_with("rw1"));
            prop_assert_eq!(encoded.parse::<EndpointIdentity>().unwrap(), EndpointIdentity(bytes));
        }
    }
}
