use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use futures_util::future::BoxFuture;
use rustls_acme::{AccountCache, CertCache};
use serde::{Deserialize, Serialize};

use super::{
    CertificateOwner, CertificateValidation, RelayCertificateSnapshot, existing_real_directory,
    hex_digest, private_directory, private_regular_file,
};

const MAX_STATE_BYTES: u64 = 1024 * 1024;

/// Real persistence boundaries, also usable for storage fault injection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreOperation {
    GenerationSync,
    GenerationRename,
    GenerationDirectorySync,
    ManifestSync,
    ManifestRename,
    ManifestDirectorySync,
    CleanupDirectorySync,
}

/// Filesystem durability adapter. Implementations must perform the requested operation
/// before returning success. No write job may outlive the process holding ownership.
pub trait CertificateStoreIo: Send + Sync {
    fn read_file(&self, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
        read_private(path, limit)
    }
    fn sync_file(&self, file: &File, operation: StoreOperation) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path, operation: StoreOperation) -> io::Result<()>;
    fn sync_directory(&self, directory: &Path, operation: StoreOperation) -> io::Result<()>;
}

#[derive(Debug)]
pub struct LocalCertificateStoreIo;

impl CertificateStoreIo for LocalCertificateStoreIo {
    fn sync_file(&self, file: &File, _: StoreOperation) -> io::Result<()> {
        file.sync_all()
    }
    fn rename(&self, from: &Path, to: &Path, _: StoreOperation) -> io::Result<()> {
        fs::rename(from, to)
    }
    fn sync_directory(&self, directory: &Path, _: StoreOperation) -> io::Result<()> {
        File::open(directory)?.sync_all()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    hostname: String,
    contact: String,
    directory_url: String,
    account: Option<Vec<u8>>,
    certificate: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Manifest {
    generations: Vec<String>,
}

/// An owner-only cache adapter for rustls-acme. Each immutable generation contains a
/// complete account/certificate pair. One atomic manifest retains the current and prior
/// generation. Serving exports contain only independently validated certificate material.
#[derive(Clone)]
pub struct CertificateStore {
    inner: Arc<Store>,
}

struct Store {
    owner: CertificateOwner,
    policy: CertificateValidation,
    contact: String,
    directory_url: String,
    io: Arc<dyn CertificateStoreIo>,
    writing: Arc<Mutex<()>>,
    failed: AtomicBool,
}

impl CertificateStore {
    pub fn open(
        owner: CertificateOwner,
        policy: CertificateValidation,
        contact: &str,
        directory_url: &str,
    ) -> io::Result<Self> {
        Self::open_with_io(
            owner,
            policy,
            contact,
            directory_url,
            Arc::new(LocalCertificateStoreIo),
        )
    }

    pub fn open_with_io(
        owner: CertificateOwner,
        policy: CertificateValidation,
        contact: &str,
        directory_url: &str,
        io: Arc<dyn CertificateStoreIo>,
    ) -> io::Result<Self> {
        let writing = owner.writing.clone();
        let _guard = writing.lock().expect("certificate store mutex poisoned");
        let directory = owner.directory.join("committed");
        private_directory(&directory)?;
        private_directory(&directory.join("generations"))?;
        let result = Self {
            inner: Arc::new(Store {
                owner,
                policy,
                contact: contact.to_owned(),
                directory_url: directory_url.to_owned(),
                io,
                writing: writing.clone(),
                failed: AtomicBool::new(false),
            }),
        };
        let generation = result.inner.load()?;
        if let Some(account) = &generation.account {
            validate_account(account)?;
        }
        result.inner.recover_manifest()?;
        // A new owner re-establishes durability after an interrupted publication. Failure
        // blocks ACME entirely; an already installed Relay certificate snapshot remains independent.
        result.inner.sync_committed()?;
        result.inner.prune()?;
        Ok(result)
    }

    pub(super) async fn import_legacy(&self) -> io::Result<()> {
        let directory = self.inner.directory();
        if !tokio::task::spawn_blocking(move || read_manifest(&directory))
            .await
            .map_err(io::Error::other)??
            .generations
            .is_empty()
        {
            return Ok(());
        }
        let contacts = vec![self.inner.contact.clone()];
        let domains = vec![self.inner.policy.hostname.as_str().to_owned()];
        let url = self.inner.directory_url.clone();
        let state = self.inner.owner.directory.clone();
        // Read the Endpoint-format files directly so a planted symlink is refused, never followed.
        let account_path = state.join(crate::acme_cache::account_file_name(&contacts, &url));
        let cert_path = state.join(crate::acme_cache::cert_file_name(&domains, &url));
        let (legacy_account, legacy_cert) = tokio::task::spawn_blocking(move || {
            Ok::<_, io::Error>((read_legacy(&account_path)?, read_legacy(&cert_path)?))
        })
        .await
        .map_err(io::Error::other)??;
        if let Some(account) = legacy_account {
            self.store_account(&contacts, &self.inner.directory_url, &account)
                .await?;
        }
        if let Some(pem) = legacy_cert
            && RelayCertificateSnapshot::validate(&pem, &self.inner.policy, self.inner.policy.now())
                .is_ok()
        {
            self.store_cert(&domains, &self.inner.directory_url, &pem)
                .await?;
        }
        Ok(())
    }

    /// Read committed immutable material without acquiring ownership or writing any file.
    pub fn read_snapshot(
        directory: &Path,
        policy: &CertificateValidation,
        now: SystemTime,
    ) -> io::Result<Option<RelayCertificateSnapshot>> {
        let path = directory.join("committed");
        // A passive reader writes nothing, so it only checks: a symlinked directory could
        // point the reader at another certificate and key.
        if !existing_real_directory(&path)? {
            return Ok(None);
        }
        existing_real_directory(&path.join("generations"))?;
        // Readers can race a later owner's garbage collection. Re-read the atomic
        // manifest rather than copying a mutable file or accepting a partial generation.
        for _ in 0..3 {
            let manifest = read_manifest(&path)?;
            for id in &manifest.generations {
                // Passive serving reads only the owner-published certificate/key export.
                // Account state remains in its separate immutable owner-only cache blob.
                if let Ok(pem) = read_private(
                    &path.join("generations").join(format!("{id}.pem")),
                    MAX_STATE_BYTES,
                ) && let Ok(snapshot) = RelayCertificateSnapshot::validate(&pem, policy, now)
                {
                    return Ok(Some(snapshot));
                }
            }
            if manifest.generations.is_empty() {
                return Ok(None);
            }
        }
        Err(invalid_state())
    }

    /// Revalidate and sync the committed snapshot immediately before an irreversible drain.
    /// The caller supplies its entire warm/drain/takeover/recovery/clock budget.
    pub fn export_snapshot(
        &self,
        required_remaining: Duration,
    ) -> io::Result<RelayCertificateSnapshot> {
        let _guard = self
            .inner
            .writing
            .lock()
            .expect("certificate store mutex poisoned");
        if self.inner.failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "certificate persistence requires recovery",
            ));
        }
        self.inner.sync_committed()?;
        let mut policy = self.inner.policy.clone();
        policy.minimum_remaining = policy.minimum_remaining.max(required_remaining);
        Self::read_snapshot(
            self.inner.owner.directory(),
            &policy,
            self.inner.policy.now(),
        )?
        .ok_or_else(invalid_state)
    }
}

impl Store {
    fn directory(&self) -> PathBuf {
        self.owner.directory.join("committed")
    }

    fn recover_manifest(&self) -> io::Result<()> {
        let directory = self.directory();
        let manifest = read_manifest_with_io(&directory, self.io.as_ref())?;
        let retained: Vec<_> = manifest
            .generations
            .iter()
            .filter(|id| read_generation_with_io(&directory, id, self.io.as_ref()).is_ok())
            .cloned()
            .collect();
        for id in &retained {
            let generation = read_generation_with_io(&directory, id, self.io.as_ref())?;
            if let Some(pem) = generation.certificate
                && RelayCertificateSnapshot::validate(&pem, &self.policy, self.policy.now()).is_ok()
            {
                let export = directory.join("generations").join(format!("{id}.pem"));
                if read_private(&export, MAX_STATE_BYTES).ok().as_deref() != Some(pem.as_slice()) {
                    self.publish_blob(&export, &pem)?;
                }
            }
        }
        if retained == manifest.generations {
            return Ok(());
        }
        if retained.is_empty() {
            return Err(invalid_state());
        }
        for id in &retained {
            self.io.sync_file(
                &File::open(directory.join("generations").join(id))?,
                StoreOperation::GenerationSync,
            )?;
        }
        self.io.sync_directory(
            &directory.join("generations"),
            StoreOperation::GenerationDirectorySync,
        )?;
        self.publish_manifest(&Manifest {
            generations: retained,
        })
    }

    fn publish_manifest(&self, manifest: &Manifest) -> io::Result<()> {
        let directory = self.directory();
        let manifest = serde_json::to_vec(manifest).map_err(|_| invalid_state())?;
        let candidate = directory.join("candidate.json");
        let file = write_private(&candidate, &manifest)?;
        self.io.sync_file(&file, StoreOperation::ManifestSync)?;
        self.io.rename(
            &candidate,
            &directory.join("current.json"),
            StoreOperation::ManifestRename,
        )?;
        self.io
            .sync_directory(&directory, StoreOperation::ManifestDirectorySync)
    }

    fn load(&self) -> io::Result<Generation> {
        let directory = self.directory();
        let manifest = read_manifest_with_io(&directory, self.io.as_ref())?;
        if manifest.generations.is_empty() {
            return Ok(Generation {
                hostname: self.policy.hostname.as_str().to_owned(),
                contact: self.contact.clone(),
                directory_url: self.directory_url.clone(),
                ..Generation::default()
            });
        }
        for id in manifest.generations {
            if let Ok(generation) = read_generation_with_io(&directory, &id, self.io.as_ref()) {
                if generation.hostname != self.policy.hostname.as_str()
                    || generation.contact != self.contact
                    || generation.directory_url != self.directory_url
                {
                    return Err(invalid_state());
                }
                if let Some(account) = &generation.account {
                    validate_account(account)?;
                }
                return Ok(generation);
            }
        }
        Err(invalid_state())
    }

    fn sync_committed(&self) -> io::Result<()> {
        let directory = self.directory();
        let manifest = read_manifest_with_io(&directory, self.io.as_ref())?;
        for id in manifest.generations {
            let file = File::open(directory.join("generations").join(&id))?;
            self.io.sync_file(&file, StoreOperation::GenerationSync)?;
            let export = directory.join("generations").join(format!("{id}.pem"));
            if export.try_exists()? {
                self.io
                    .sync_file(&File::open(export)?, StoreOperation::GenerationSync)?;
            }
        }
        self.io.sync_directory(
            &directory.join("generations"),
            StoreOperation::GenerationDirectorySync,
        )?;
        if directory.join("current.json").try_exists()? {
            self.io.sync_file(
                &File::open(directory.join("current.json"))?,
                StoreOperation::ManifestSync,
            )?;
        }
        self.io
            .sync_directory(&directory, StoreOperation::ManifestDirectorySync)
    }

    fn publish(&self, generation: Generation) -> io::Result<()> {
        let directory = self.directory();
        let bytes = serde_json::to_vec(&generation).map_err(|_| invalid_state())?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(invalid_state());
        }
        let id = hex_digest(&bytes);
        // Clean up only unreferenced prior candidates before starting another bounded write.
        self.prune()?;
        self.publish_blob(&directory.join("generations").join(&id), &bytes)?;
        if let Some(pem) = &generation.certificate {
            self.publish_blob(
                &directory.join("generations").join(format!("{id}.pem")),
                pem,
            )?;
        }
        let previous = read_manifest_with_io(&directory, self.io.as_ref())?
            .generations
            .into_iter()
            .find(|old| {
                *old != id && read_generation_with_io(&directory, old, self.io.as_ref()).is_ok()
            });
        let mut generations = vec![id];
        generations.extend(previous);
        self.publish_manifest(&Manifest { generations })?;
        self.prune()
    }

    fn prune(&self) -> io::Result<()> {
        let directory = self.directory();
        let manifest = read_manifest_with_io(&directory, self.io.as_ref())?;
        let mut removed = false;
        for entry in fs::read_dir(directory.join("generations"))? {
            let entry = entry?;
            if !manifest.generations.iter().any(|id| {
                entry.file_name() == id.as_str()
                    || entry.file_name() == format!("{id}.pem").as_str()
            }) {
                fs::remove_file(entry.path())?;
                removed = true;
            }
        }
        if removed {
            self.io.sync_directory(
                &directory.join("generations"),
                StoreOperation::CleanupDirectorySync,
            )?;
        }
        Ok(())
    }

    fn publish_blob(&self, destination: &Path, bytes: &[u8]) -> io::Result<()> {
        let directory = self.directory().join("generations");
        let candidate = directory.join("candidate");
        let file = write_private(&candidate, bytes)?;
        self.io.sync_file(&file, StoreOperation::GenerationSync)?;
        self.io
            .rename(&candidate, destination, StoreOperation::GenerationRename)?;
        self.io
            .sync_directory(&directory, StoreOperation::GenerationDirectorySync)
    }

    fn check(&self, names: &[String], expected: &str, url: &str) -> io::Result<()> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "certificate persistence requires recovery",
            ));
        }
        if names != [expected] || url != self.directory_url {
            return Err(invalid_state());
        }
        Ok(())
    }
}

// Explicit boxed signatures match the dependency's public async-trait interface without
// adding a macro dependency. Blocking I/O owns the process-held lock and never unlocks it.
impl CertCache for CertificateStore {
    type EC = io::Error;
    fn load_cert<'a, 'b, 'c, 'f>(
        &'a self,
        domains: &'b [String],
        url: &'c str,
    ) -> BoxFuture<'f, io::Result<Option<Vec<u8>>>>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.inner
                .check(domains, self.inner.policy.hostname.as_str(), url)?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || {
                let generation = this.inner.load()?;
                // An expired or otherwise invalid prior certificate cannot become ordinary
                // serving material. Keep its account and permit a fresh acquisition.
                Ok(generation.certificate.and_then(|pem| {
                    RelayCertificateSnapshot::validate(
                        &pem,
                        &this.inner.policy,
                        this.inner.policy.now(),
                    )
                    .ok()
                    .map(|snapshot| snapshot.to_pem())
                }))
            })
            .await
            .map_err(io::Error::other)?
        })
    }
    fn store_cert<'a, 'b, 'c, 'd, 'f>(
        &'a self,
        domains: &'b [String],
        url: &'c str,
        cert: &'d [u8],
    ) -> BoxFuture<'f, io::Result<()>>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.inner
                .check(domains, self.inner.policy.hostname.as_str(), url)?;
            let snapshot = RelayCertificateSnapshot::validate(
                cert,
                &self.inner.policy,
                self.inner.policy.now(),
            )?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || {
                let _guard = this
                    .inner
                    .writing
                    .lock()
                    .expect("certificate store mutex poisoned");
                let mut generation = this.inner.load()?;
                generation.certificate = Some(snapshot.to_pem());
                let result = this.inner.publish(generation);
                if result.is_err() {
                    this.inner.failed.store(true, Ordering::SeqCst);
                }
                result
            })
            .await
            .map_err(io::Error::other)?
        })
    }
}

impl AccountCache for CertificateStore {
    type EA = io::Error;
    fn load_account<'a, 'b, 'c, 'f>(
        &'a self,
        contacts: &'b [String],
        url: &'c str,
    ) -> BoxFuture<'f, io::Result<Option<Vec<u8>>>>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.inner.check(contacts, &self.inner.contact, url)?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || Ok(this.inner.load()?.account))
                .await
                .map_err(io::Error::other)?
        })
    }
    fn store_account<'a, 'b, 'c, 'd, 'f>(
        &'a self,
        contacts: &'b [String],
        url: &'c str,
        account: &'d [u8],
    ) -> BoxFuture<'f, io::Result<()>>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.inner.check(contacts, &self.inner.contact, url)?;
            validate_account(account)?;
            let account = account.to_vec();
            let this = self.clone();
            tokio::task::spawn_blocking(move || {
                let _guard = this
                    .inner
                    .writing
                    .lock()
                    .expect("certificate store mutex poisoned");
                let mut generation = this.inner.load()?;
                generation.account = Some(account);
                let result = this.inner.publish(generation);
                if result.is_err() {
                    this.inner.failed.store(true, Ordering::SeqCst);
                }
                result
            })
            .await
            .map_err(io::Error::other)?
        })
    }
}

fn validate_account(bytes: &[u8]) -> io::Result<()> {
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(bytes);
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| invalid_state())?;
    if pair.algorithm() != &rcgen::PKCS_ECDSA_P256_SHA256 {
        return Err(invalid_state());
    }
    Ok(())
}

fn read_manifest(directory: &Path) -> io::Result<Manifest> {
    read_manifest_with_io(directory, &LocalCertificateStoreIo)
}

fn read_manifest_with_io(directory: &Path, io: &dyn CertificateStoreIo) -> io::Result<Manifest> {
    let path = directory.join("current.json");
    let bytes = match io.read_file(&path, 512) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Manifest::default()),
        Err(error) => return Err(error),
    };
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| invalid_state())?;
    if manifest.generations.is_empty()
        || manifest.generations.len() > 2
        || manifest.generations.iter().any(|id| {
            id.len() != 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(invalid_state());
    }
    Ok(manifest)
}

fn read_generation_with_io(
    directory: &Path,
    id: &str,
    io: &dyn CertificateStoreIo,
) -> io::Result<Generation> {
    let bytes = io.read_file(&directory.join("generations").join(id), MAX_STATE_BYTES)?;
    if hex_digest(&bytes) != id {
        return Err(invalid_state());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid_state())
}

fn read_private(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    private_regular_file(path)?;
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid_state());
    }
    Ok(bytes)
}

/// A legacy `DirCache` file, or `None` when it is absent. A symlink is refused.
fn read_legacy(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_private(path, MAX_STATE_BYTES).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<File> {
    // Candidate names are owner-only and bounded; discard an interrupted candidate.
    if path.try_exists()? {
        private_regular_file(path)?;
        fs::remove_file(path)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    Ok(file)
}

fn invalid_state() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid committed Relay certificate state",
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls_acme::{AccountCache, CertCache};

    use super::{CertificateStore, RelayCertificateSnapshot};
    use crate::acme_cache::EndpointAcmeCache;
    use crate::relay_certificate::{CertificateOwner, CertificateValidation};

    const DIRECTORY_URL: &str = "https://ca.example.test/directory";
    const CONTACT: &str = "mailto:admin@example.test";
    const RELAY_HOSTNAME: &str = "tunnel.example.test";
    const PUBLIC_HOSTNAME: &str = "app.example.test";

    /// One CA signs both roles' leaves, so the Relay policy would accept the Endpoint
    /// certificate on trust alone. Only its hostname keeps it out of the Relay store.
    fn issue(issuer: &Issuer<'_, KeyPair>, hostname: &str) -> Vec<u8> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![hostname.to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(90);
        let leaf = params.signed_by(&key, issuer).unwrap();
        format!("{}{}", key.serialize_pem(), leaf.pem()).into_bytes()
    }

    fn file_names(directory: &std::path::Path) -> BTreeSet<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn test_issuer() -> (Issuer<'static, KeyPair>, rustls::RootCertStore) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        (Issuer::new(ca, ca_key), roots)
    }

    #[tokio::test]
    async fn relay_store_and_endpoint_cache_share_one_state_directory() {
        let tempdir = tempfile::tempdir().unwrap();
        let shared = tempdir.path().join("acme");

        let (issuer, roots) = test_issuer();
        let relay_pem = issue(&issuer, RELAY_HOSTNAME);
        let endpoint_pem = issue(&issuer, PUBLIC_HOSTNAME);

        let relay_domains = vec![RELAY_HOSTNAME.to_owned()];
        let endpoint_domains = vec![PUBLIC_HOSTNAME.to_owned()];
        let contacts = vec![CONTACT.to_owned()];

        // The Relay takes ownership first, then the Endpoint writes its rustls-acme
        // cache into the same directory before the Relay opens its store.
        let owner = CertificateOwner::try_acquire(&shared).unwrap().unwrap();
        let endpoint = EndpointAcmeCache::new(shared.clone());
        let account = rustls_acme::acme::Account::generate_key_pair();
        endpoint
            .store_account(&contacts, DIRECTORY_URL, &account)
            .await
            .unwrap();
        endpoint
            .store_cert(&endpoint_domains, DIRECTORY_URL, &endpoint_pem)
            .await
            .unwrap();

        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();
        let relay = CertificateStore::open(owner, policy.clone(), CONTACT, DIRECTORY_URL).unwrap();
        relay.import_legacy().await.unwrap();

        // Legacy import ignores the Endpoint certificate. The account is shared on
        // purpose: one email means one Let's Encrypt account for both roles.
        assert_eq!(
            relay
                .load_cert(&relay_domains, DIRECTORY_URL)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            relay.load_account(&contacts, DIRECTORY_URL).await.unwrap(),
            Some(account.clone())
        );

        relay
            .store_cert(&relay_domains, DIRECTORY_URL, &relay_pem)
            .await
            .unwrap();

        // Neither role reads the other's certificate.
        assert_eq!(
            endpoint
                .load_cert(&relay_domains, DIRECTORY_URL)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            endpoint
                .load_cert(&endpoint_domains, DIRECTORY_URL)
                .await
                .unwrap(),
            Some(endpoint_pem)
        );
        assert!(
            relay
                .load_cert(&endpoint_domains, DIRECTORY_URL)
                .await
                .is_err()
        );
        assert_eq!(
            relay
                .export_snapshot(Duration::from_secs(7200))
                .unwrap()
                .fingerprint(),
            RelayCertificateSnapshot::validate(&relay_pem, &policy, policy.now())
                .unwrap()
                .fingerprint()
        );

        let top_level = file_names(&shared);
        let relay_entries: BTreeSet<String> = ["committed", "owner.lock"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let endpoint_entries: BTreeSet<String> =
            top_level.difference(&relay_entries).cloned().collect();
        assert!(relay_entries.is_subset(&top_level), "{top_level:?}");
        assert_eq!(endpoint_entries.len(), 2, "{top_level:?}");
        assert!(
            endpoint_entries
                .iter()
                .all(|name| name.starts_with("cached_account_") || name.starts_with("cached_cert_")),
            "{top_level:?}"
        );
        assert!(
            file_names(&shared.join("committed"))
                .iter()
                .all(|name| !name.starts_with("cached_")),
        );
        assert!(file_names(&shared.join("committed")).contains("current.json"));
    }
    /// Every directory the roles create is `0700` and every file they write is `0600`,
    /// whatever the umask.
    #[cfg(unix)]
    #[test]
    fn both_roles_write_acme_state_privately_under_umask_022_and_000() {
        crate::private_permissions::test_support::run_under_umasks(
            "relay_certificate::store::tests::both_roles_write_acme_state_privately_under_umask_022_and_000",
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(write_both_roles_acme_state_and_assert_private_modes());
            },
        );
    }

    #[cfg(unix)]
    async fn write_both_roles_acme_state_and_assert_private_modes() {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::tempdir().unwrap();
        let shared = tempdir.path().join("state/acme");
        let (issuer, roots) = test_issuer();
        let contacts = vec![CONTACT.to_owned()];

        let endpoint = EndpointAcmeCache::new(shared.clone());
        let account = rustls_acme::acme::Account::generate_key_pair();
        endpoint
            .store_account(&contacts, DIRECTORY_URL, &account)
            .await
            .unwrap();
        endpoint
            .store_cert(
                &[PUBLIC_HOSTNAME.to_owned()],
                DIRECTORY_URL,
                &issue(&issuer, PUBLIC_HOSTNAME),
            )
            .await
            .unwrap();
        // Rewrites replace the file and keep it private.
        endpoint
            .store_account(&contacts, DIRECTORY_URL, &account)
            .await
            .unwrap();

        let owner = CertificateOwner::try_acquire(&shared).unwrap().unwrap();
        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();
        let relay = CertificateStore::open(owner, policy, CONTACT, DIRECTORY_URL).unwrap();
        relay
            .store_account(&contacts, DIRECTORY_URL, &account)
            .await
            .unwrap();
        relay
            .store_cert(
                &[RELAY_HOSTNAME.to_owned()],
                DIRECTORY_URL,
                &issue(&issuer, RELAY_HOSTNAME),
            )
            .await
            .unwrap();

        let mut pending = vec![shared.clone()];
        let mut files = 0;
        while let Some(directory) = pending.pop() {
            let mode = std::fs::metadata(&directory).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o700, "{}", directory.display());
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    pending.push(path);
                } else {
                    files += 1;
                    let mode = metadata.permissions().mode() & 0o7777;
                    assert_eq!(mode, 0o600, "{}", path.display());
                }
            }
        }
        // Two Endpoint cache files, the owner lock, the manifest, and generation blobs.
        assert!(files >= 5, "{files}");
    }

    /// A symlink inside the state directory could redirect writes, so the store refuses it.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_committed_directory_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        let owner = CertificateOwner::try_acquire(&state).unwrap().unwrap();
        let elsewhere = tempdir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, state.join("committed")).unwrap();
        let (_, roots) = test_issuer();
        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();

        let Err(error) = CertificateStore::open(owner, policy, CONTACT, DIRECTORY_URL) else {
            panic!("a symlinked committed directory must be refused");
        };
        assert_eq!(
            error.to_string(),
            "certificate directory is not a directory"
        );
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
    }

    /// A passive Relay reads committed state without owning the directory. It must refuse a
    /// symlinked `committed/` instead of serving the certificate and key behind the link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_passive_read_refuses_a_symlinked_committed_directory() {
        let tempdir = tempfile::tempdir().unwrap();
        let (issuer, roots) = test_issuer();
        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();
        let elsewhere = tempdir.path().join("elsewhere");
        let owner = CertificateOwner::try_acquire(&elsewhere).unwrap().unwrap();
        let store = CertificateStore::open(owner, policy.clone(), CONTACT, DIRECTORY_URL).unwrap();
        store
            .store_cert(
                &[RELAY_HOSTNAME.to_owned()],
                DIRECTORY_URL,
                &issue(&issuer, RELAY_HOSTNAME),
            )
            .await
            .unwrap();
        let now = policy.now();
        assert!(
            CertificateStore::read_snapshot(&elsewhere, &policy, now)
                .unwrap()
                .is_some()
        );
        let state = tempdir.path().join("acme");
        std::fs::create_dir(&state).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("committed"), state.join("committed")).unwrap();

        let error = CertificateStore::read_snapshot(&state, &policy, now).unwrap_err();

        assert_eq!(
            error.to_string(),
            "certificate directory is not a directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_passive_read_of_missing_state_writes_nothing() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        std::fs::create_dir(&state).unwrap();
        let (_, roots) = test_issuer();
        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();

        let snapshot = CertificateStore::read_snapshot(&state, &policy, policy.now()).unwrap();

        assert!(snapshot.is_none());
        assert!(std::fs::read_dir(&state).unwrap().next().is_none());
    }

    /// Legacy import must not follow a link planted at the account file's computable name:
    /// that would import someone else's key as the Relay's ACME account.
    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_import_refuses_a_symlinked_account_file() {
        let tempdir = tempfile::tempdir().unwrap();
        let shared = tempdir.path().join("acme");
        let elsewhere = tempdir.path().join("elsewhere");
        let contacts = vec![CONTACT.to_owned()];
        let account = rustls_acme::acme::Account::generate_key_pair();
        EndpointAcmeCache::new(elsewhere.clone())
            .store_account(&contacts, DIRECTORY_URL, &account)
            .await
            .unwrap();
        let names = file_names(&elsewhere);
        let name = names.first().unwrap();
        let owner = CertificateOwner::try_acquire(&shared).unwrap().unwrap();
        std::os::unix::fs::symlink(elsewhere.join(name), shared.join(name)).unwrap();
        let (_, roots) = test_issuer();
        let policy = CertificateValidation::new(
            RELAY_HOSTNAME.try_into().unwrap(),
            Arc::new(roots),
            Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .unwrap();
        let relay = CertificateStore::open(owner, policy, CONTACT, DIRECTORY_URL).unwrap();

        let error = relay.import_legacy().await.unwrap_err();

        assert_eq!(error.to_string(), "certificate state is not a regular file");
        assert_eq!(
            relay.load_account(&contacts, DIRECTORY_URL).await.unwrap(),
            None
        );
    }
}
