//! Relay certificate serving and process-held ACME ownership.

mod controller;
mod route;
mod store;
pub use controller::{RelayAcmeOptions, RelayCertificateController, RelayCertificateStatus};
pub use route::{
    ChallengeRouteObserver, ChallengeRouteRequest, ConsumedChallengeRoute, TcpChallengeRoute,
};
pub use store::{CertificateStore, CertificateStoreIo, LocalCertificateStoreIo, StoreOperation};

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

/// Trust and lifetime requirements for every serving certificate, including cached ones.
#[derive(Clone)]
pub struct CertificateValidation {
    hostname: crate::RelayHostname,
    roots: Arc<rustls::RootCertStore>,
    minimum_remaining: Duration,
    safety_margin: Duration,
    clock: Arc<dyn CertificateClock>,
}

/// Wall time used for certificate admission. ACME's own renewal timer remains owned by
/// rustls-acme; this clock controls Core's independent validation and safety deadline.
pub trait CertificateClock: Send + Sync {
    fn now(&self) -> SystemTime;
}
struct SystemCertificateClock;
impl CertificateClock for SystemCertificateClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}
impl std::fmt::Debug for CertificateValidation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateValidation")
            .field("hostname", &self.hostname)
            .field("minimum_remaining", &self.minimum_remaining)
            .field("safety_margin", &self.safety_margin)
            .finish()
    }
}

impl CertificateValidation {
    pub fn new(
        hostname: crate::RelayHostname,
        roots: Arc<rustls::RootCertStore>,
        minimum_remaining: Duration,
        safety_margin: Duration,
    ) -> io::Result<Self> {
        if safety_margin.is_zero() || minimum_remaining <= safety_margin {
            return Err(io::Error::other(
                "certificate lifetime budget must exceed a positive safety margin",
            ));
        }
        Ok(Self {
            hostname,
            roots,
            minimum_remaining,
            safety_margin,
            clock: Arc::new(SystemCertificateClock),
        })
    }
    pub fn hostname(&self) -> &crate::RelayHostname {
        &self.hostname
    }

    pub fn with_clock(mut self, clock: Arc<dyn CertificateClock>) -> Self {
        self.clock = clock;
        self
    }
    pub(super) fn now(&self) -> SystemTime {
        self.clock.now()
    }
}

/// Immutable private certificate and key material. Contains no account or authorization state.
#[derive(Clone)]
pub struct RelayCertificateSnapshot {
    pem: Arc<[u8]>,
    key: Arc<CertifiedKey>,
    valid_from: SystemTime,
    expires_at: SystemTime,
    fingerprint: String,
}

impl std::fmt::Debug for RelayCertificateSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateSnapshot")
            .field("fingerprint", &self.fingerprint)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl RelayCertificateSnapshot {
    /// Validate owned immutable material before using it for ordinary TLS or handoff.
    pub fn validate(
        pem: &[u8],
        policy: &CertificateValidation,
        now: SystemTime,
    ) -> io::Result<Self> {
        if pem.len() > 128 * 1024 {
            return Err(invalid_certificate());
        }
        let chain = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid_certificate())?;
        let leaf = chain.first().ok_or_else(invalid_certificate)?;
        let private_key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| invalid_certificate())?;
        let key = CertifiedKey::from_der(chain.clone(), private_key, &crate::crypto::provider())
            .map_err(|_| invalid_certificate())?;
        key.keys_match().map_err(|_| invalid_certificate())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            policy.roots.clone(),
            crate::crypto::provider(),
        )
        .build()
        .map_err(|_| invalid_certificate())?;
        let name = ServerName::try_from(policy.hostname.as_str().to_owned())
            .map_err(|_| invalid_certificate())?;
        verifier
            .verify_server_cert(
                leaf,
                &chain[1..],
                &name,
                &[],
                UnixTime::since_unix_epoch(
                    now.duration_since(SystemTime::UNIX_EPOCH)
                        .map_err(|_| invalid_certificate())?,
                ),
            )
            .map_err(|_| invalid_certificate())?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| invalid_certificate())?;
        let expires_at = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(
                u64::try_from(parsed.validity().not_after.timestamp())
                    .map_err(|_| invalid_certificate())?,
            ))
            .ok_or_else(invalid_certificate)?;
        let valid_from = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(
                u64::try_from(parsed.validity().not_before.timestamp())
                    .map_err(|_| invalid_certificate())?,
            ))
            .ok_or_else(invalid_certificate)?;
        if expires_at
            .duration_since(now)
            .map_err(|_| invalid_certificate())?
            < policy.minimum_remaining
        {
            return Err(invalid_certificate());
        }
        // Canonicalize the blob. No extra PEM blocks, account data or arbitrary comments
        // supplied by a caller can ride along in the serving export.
        let private_key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| invalid_certificate())?;
        let pair = rcgen::KeyPair::try_from(&private_key).map_err(|_| invalid_certificate())?;
        let mut canonical = pair.serialize_pem();
        let text = std::str::from_utf8(pem).map_err(|_| invalid_certificate())?;
        for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let (body, _) = block
                .split_once("-----END CERTIFICATE-----")
                .ok_or_else(invalid_certificate)?;
            canonical.push_str("-----BEGIN CERTIFICATE-----");
            canonical.push_str(body);
            canonical.push_str("-----END CERTIFICATE-----\n");
        }
        Ok(Self {
            pem: canonical.into_bytes().into(),
            key: Arc::new(key),
            valid_from,
            expires_at,
            fingerprint: hex_digest(leaf.as_ref()),
        })
    }

    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Private transport bytes for an authenticated, local handoff. Never log these bytes.
    pub fn to_pem(&self) -> Vec<u8> {
        self.pem.to_vec()
    }
}

fn invalid_certificate() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Relay certificate failed identity, key, trust or lifetime validation",
    )
}

// Retain the descriptor even when an embedder drops its runtime. No voluntary unlock can
// race a forgotten future or inherited resolver. std opens descriptors close-on-exec.
static PROCESS_OWNERS: Mutex<Vec<Arc<File>>> = Mutex::new(Vec::new());

/// Exclusive local ACME ownership, retained until this process exits.
///
/// Every participating process must use the same private directory on a local filesystem.
/// Never unlink, replace, clone, pass or inherit the lock descriptor. Forking an owner is
/// unsupported. Upgrades from binaries without this lock must be sequential.
#[derive(Clone, Debug)]
pub struct CertificateOwner {
    directory: PathBuf,
    _file: Arc<File>,
    writing: Arc<Mutex<()>>,
}

impl CertificateOwner {
    /// Attempt ownership without waiting or disturbing the current owner.
    pub fn try_acquire(directory: &Path) -> io::Result<Option<Self>> {
        private_state_directory(directory)?;
        let path = directory.join("owner.lock");
        let exists = match fs::symlink_metadata(&path) {
            Ok(_) => {
                private_regular_file(&path)?;
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let file = match open_owner_lock(&path, exists) {
            // Another process created the lock first: check what it made, then share it.
            Err(error) if !exists && error.kind() == io::ErrorKind::AlreadyExists => {
                private_regular_file(&path)?;
                open_owner_lock(&path, true)?
            }
            result => result?,
        };
        private_regular_file(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
        // Warn once per acquisition, not on every retry while another owner runs.
        crate::private_permissions::warn_about_loose_acme_state("relay", directory);
        let file = Arc::new(file);
        PROCESS_OWNERS
            .lock()
            .expect("process ownership mutex poisoned")
            .push(file.clone());
        Ok(Some(Self {
            directory: directory.to_owned(),
            _file: file,
            writing: Arc::new(Mutex::new(())),
        }))
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

/// Open the lock without ever creating a file through a symlink. A lock the lstat found
/// missing is created with `create_new`, which fails on any existing name, including a
/// dangling link planted after the lstat. An existing lock is opened without `create`, and
/// the caller checks it again after opening.
fn open_owner_lock(path: &Path, exists: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if !exists {
        options.create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
    }
    options.open(path)
}

/// A directory builder whose new directories are private to their owner on Unix.
///
/// The Relay and the Endpoint share the default ACME state directory, so both create it
/// through this builder.
pub(crate) fn owner_only_dir_builder() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

/// Prepare the configured ACME state directory. The path itself may be a symlink to a
/// directory, so operators can point it at another volume. Entries inside it never may.
pub(crate) fn private_state_directory(path: &Path) -> io::Result<()> {
    prepare_directory(path, |path| fs::metadata(path))
}

/// Prepare a directory inside the ACME state directory. A symlink is refused, because it
/// could redirect writes.
pub(crate) fn private_directory(path: &Path) -> io::Result<()> {
    prepare_directory(path, |path| fs::symlink_metadata(path))
}

fn prepare_directory(
    path: &Path,
    metadata: fn(&Path) -> io::Result<fs::Metadata>,
) -> io::Result<()> {
    if !path.try_exists()? {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.try_exists()? {
            private_directory(parent)?;
        }
        match owner_only_dir_builder().create(path) {
            Ok(()) => File::open(parent)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    if !metadata(path)?.is_dir() {
        return Err(not_a_directory());
    }
    require_unix_permissions()
}

/// Whether a directory inside the ACME state directory exists, without creating it. A
/// symlink or any other non-directory is refused, like [`private_directory`] does.
pub(crate) fn existing_real_directory(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => require_unix_permissions().map(|()| true),
        Ok(_) => Err(not_a_directory()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn not_a_directory() -> io::Error {
    io::Error::other("certificate directory is not a directory")
}

fn private_regular_file(path: &Path) -> io::Result<()> {
    require_regular_file(path)?;
    require_unix_permissions()
}

fn require_regular_file(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("certificate state is not a regular file"));
    }
    Ok(())
}

/// Read a file inside the ACME state directory, at most `limit` bytes. Both roles read
/// their cache through this, so both refuse a symlink or other non-regular file with one
/// wording. A missing file is `NotFound`.
pub(crate) fn read_state_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    require_regular_file(path)?;
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate state is too large",
        ));
    }
    Ok(bytes)
}

/// Private storage needs Unix permissions. A loose mode is not an error here: ownership
/// acquisition warns about it once, through [`crate::private_permissions`]. Symlinks inside
/// the state directory are refused before this check, because callers read
/// `symlink_metadata` and accept only a real directory or regular file.
fn require_unix_permissions() -> io::Result<()> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err(io::Error::other(
            "private certificate storage requires Unix permissions",
        ))
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::CertificateOwner;
    use crate::private_permissions::test_support::captured_warnings;

    fn mode(path: &std::path::Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_loose_state_directory_and_cache_files_warn_and_keep_their_modes() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o2770)).unwrap();
        let cached = state.join("cached_account_shared");
        fs::write(&cached, b"account").unwrap();
        fs::set_permissions(&cached, fs::Permissions::from_mode(0o644)).unwrap();

        let (owner, warnings) = captured_warnings(|| CertificateOwner::try_acquire(&state));

        assert!(owner.unwrap().is_some());
        assert_eq!(
            warnings,
            [
                format!(
                    "relay warning: ACME state directory {} is accessible by group or others (mode 2770); restrict it with `chmod 700`",
                    state.display()
                ),
                format!(
                    "relay warning: ACME cache file {} is accessible by group or others (mode 0644); restrict it with `chmod 600`",
                    cached.display()
                ),
            ]
        );
        assert_eq!(mode(&state), 0o2770);
        assert_eq!(mode(&cached), 0o644);
    }

    #[test]
    fn a_symlinked_state_directory_is_followed() {
        let tempdir = tempfile::tempdir().unwrap();
        let target = tempdir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let link = tempdir.path().join("acme");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(CertificateOwner::try_acquire(&link).unwrap().is_some());
        assert!(target.join("owner.lock").is_file());
    }

    #[test]
    fn a_symlinked_owner_lock_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let elsewhere = tempdir.path().join("elsewhere.lock");
        fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, state.join("owner.lock")).unwrap();

        let error = CertificateOwner::try_acquire(&state).unwrap_err();
        assert_eq!(error.to_string(), "certificate state is not a regular file");
    }

    /// The lstat and the open can race: a dangling link planted after the lstat found
    /// nothing must never create a file at the link's target.
    #[test]
    fn a_dangling_owner_lock_link_planted_after_the_check_creates_nothing() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        fs::create_dir(&state).unwrap();
        let target = tempdir.path().join("planted");
        let lock = state.join("owner.lock");
        std::os::unix::fs::symlink(&target, &lock).unwrap();

        let error = super::open_owner_lock(&lock, false).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!target.exists(), "the link target must not be created");
    }

    #[test]
    fn a_dangling_owner_lock_link_is_refused_without_creating_its_target() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let target = tempdir.path().join("planted");
        std::os::unix::fs::symlink(&target, state.join("owner.lock")).unwrap();

        assert!(CertificateOwner::try_acquire(&state).is_err());
        assert!(!target.exists(), "the link target must not be created");
    }
}
