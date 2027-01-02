//! The Endpoint's rustls-acme cache: the `DirCache` file layout with private, atomic writes.

use std::io::{self, ErrorKind};
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls_acme::{AccountCache, CertCache};
use sha2::{Digest, Sha256};

use crate::cert_file_ops::{create_directory, replace_file_atomically_with_mode};
use crate::private_permissions::{PRIVATE_DIRECTORY_MODE, PRIVATE_FILE_MODE};
use crate::relay_certificate::read_state_file;

/// An account key or certificate chain is a few KiB; refuse anything far larger.
const MAX_CACHE_FILE_BYTES: u64 = 1024 * 1024;

/// Reads and writes the same `cached_account_*` and `cached_cert_*` files as rustls-acme's
/// `DirCache`, so existing caches keep working and the Relay can import a shared account.
///
/// Writes replace each file atomically with mode `0600` whatever the umask, and create a
/// missing directory with mode `0700`. Existing modes are never changed.
#[derive(Clone, Debug)]
pub(crate) struct EndpointAcmeCache {
    directory: PathBuf,
}

impl EndpointAcmeCache {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    async fn read(&self, file_name: String) -> io::Result<Option<Vec<u8>>> {
        let path = self.directory.join(file_name);
        let result =
            tokio::task::spawn_blocking(move || read_state_file(&path, MAX_CACHE_FILE_BYTES))
                .await
                .map_err(io::Error::other)?;
        match result {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn write(&self, file_name: String, contents: &[u8]) -> io::Result<()> {
        let directory = self.directory.clone();
        let contents = contents.to_vec();
        tokio::task::spawn_blocking(move || {
            create_directory(&directory, PRIVATE_DIRECTORY_MODE)?;
            replace_file_atomically_with_mode(
                &directory.join(file_name),
                &contents,
                PRIVATE_FILE_MODE,
            )
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Persist a certificate only if `is_authorized()` still holds inside `write_lock` immediately
    /// before touching disk. Returns `Ok(true)` if written, `Ok(false)` if fenced.
    pub(crate) async fn store_cert_guarded<F>(
        &self,
        domains: &[String],
        directory_url: &str,
        cert: &[u8],
        write_lock: std::sync::Arc<std::sync::Mutex<()>>,
        is_authorized: F,
    ) -> io::Result<bool>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let directory = self.directory.clone();
        let file_name = cert_file_name(domains, directory_url);
        let contents = cert.to_vec();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !is_authorized() {
                return Ok(false);
            }
            create_directory(&directory, PRIVATE_DIRECTORY_MODE)?;
            replace_file_atomically_with_mode(
                &directory.join(file_name),
                &contents,
                PRIVATE_FILE_MODE,
            )?;
            Ok(true)
        })
        .await
        .map_err(io::Error::other)?
    }
}

/// The `DirCache` account file name for `contacts` at `directory_url`.
fn account_file_name(contacts: &[String], directory_url: &str) -> String {
    cached_file_name("cached_account_", contacts, directory_url)
}

/// The `DirCache` certificate file name for `domains` at `directory_url`.
fn cert_file_name(domains: &[String], directory_url: &str) -> String {
    cached_file_name("cached_cert_", domains, directory_url)
}

/// `DirCache`'s file name: SHA-256 over each item and a NUL, then the directory URL.
fn cached_file_name(prefix: &str, items: &[String], directory_url: &str) -> String {
    let mut digest = Sha256::new();
    for item in items {
        digest.update(item.as_bytes());
        digest.update([0]);
    }
    digest.update(directory_url.as_bytes());
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(digest.finalize()))
}

#[async_trait::async_trait]
impl CertCache for EndpointAcmeCache {
    type EC = io::Error;

    async fn load_cert(
        &self,
        domains: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EC> {
        self.read(cert_file_name(domains, directory_url)).await
    }

    async fn store_cert(
        &self,
        domains: &[String],
        directory_url: &str,
        cert: &[u8],
    ) -> Result<(), Self::EC> {
        self.write(cert_file_name(domains, directory_url), cert)
            .await
    }
}

#[async_trait::async_trait]
impl AccountCache for EndpointAcmeCache {
    type EA = io::Error;

    async fn load_account(
        &self,
        contact: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EA> {
        self.read(account_file_name(contact, directory_url)).await
    }

    async fn store_account(
        &self,
        contact: &[String],
        directory_url: &str,
        account: &[u8],
    ) -> Result<(), Self::EA> {
        self.write(account_file_name(contact, directory_url), account)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use rustls_acme::caches::DirCache;
    use rustls_acme::{AccountCache, CertCache};

    use super::EndpointAcmeCache;

    const DIRECTORY_URL: &str = "https://ca.example.test/directory";

    fn names(directory: &std::path::Path) -> BTreeSet<String> {
        fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn the_cache_reads_and_writes_dir_cache_files() {
        let tempdir = tempfile::tempdir().unwrap();
        let ours_directory = tempdir.path().join("ours");
        let theirs_directory = tempdir.path().join("theirs");
        let ours = EndpointAcmeCache::new(ours_directory.clone());
        let theirs = DirCache::new(theirs_directory.clone());
        let domains = vec!["app.example.test".to_owned()];
        let contacts = vec!["mailto:admin@example.test".to_owned()];

        ours.store_cert(&domains, DIRECTORY_URL, b"certificate")
            .await
            .unwrap();
        ours.store_account(&contacts, DIRECTORY_URL, b"account")
            .await
            .unwrap();
        theirs
            .store_cert(&domains, DIRECTORY_URL, b"certificate")
            .await
            .unwrap();
        theirs
            .store_account(&contacts, DIRECTORY_URL, b"account")
            .await
            .unwrap();

        assert_eq!(names(&ours_directory), names(&theirs_directory));
        let from_dir_cache = DirCache::new(ours_directory);
        assert_eq!(
            from_dir_cache
                .load_cert(&domains, DIRECTORY_URL)
                .await
                .unwrap(),
            Some(b"certificate".to_vec())
        );
        let from_ours = EndpointAcmeCache::new(theirs_directory);
        assert_eq!(
            from_ours
                .load_account(&contacts, DIRECTORY_URL)
                .await
                .unwrap(),
            Some(b"account".to_vec())
        );
        assert_eq!(
            from_ours
                .load_cert(&["other.example.test".to_owned()], DIRECTORY_URL)
                .await
                .unwrap(),
            None
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rewriting_a_loose_cache_file_replaces_it_privately() {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::tempdir().unwrap();
        let cache = EndpointAcmeCache::new(tempdir.path().to_path_buf());
        let domains = vec!["app.example.test".to_owned()];
        DirCache::new(tempdir.path())
            .store_cert(&domains, DIRECTORY_URL, b"old")
            .await
            .unwrap();
        let written = names(tempdir.path());
        assert_eq!(written.len(), 1, "{written:?}");
        let path = tempdir.path().join(written.first().unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        cache
            .store_cert(&domains, DIRECTORY_URL, b"new")
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(names(tempdir.path()).len(), 1, "no temporary file remains");
    }

    /// Both roles refuse a symlinked file inside the ACME state directory, with one wording.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_cache_files_are_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let state = tempdir.path().join("acme");
        let elsewhere = tempdir.path().join("elsewhere");
        let domains = vec!["app.example.test".to_owned()];
        let contacts = vec!["mailto:admin@example.test".to_owned()];
        let planted = EndpointAcmeCache::new(elsewhere.clone());
        planted
            .store_cert(&domains, DIRECTORY_URL, b"certificate")
            .await
            .unwrap();
        planted
            .store_account(&contacts, DIRECTORY_URL, b"account")
            .await
            .unwrap();
        fs::create_dir(&state).unwrap();
        for name in names(&elsewhere) {
            std::os::unix::fs::symlink(elsewhere.join(&name), state.join(&name)).unwrap();
        }
        let cache = EndpointAcmeCache::new(state);

        let cert = cache.load_cert(&domains, DIRECTORY_URL).await.unwrap_err();
        let account = cache
            .load_account(&contacts, DIRECTORY_URL)
            .await
            .unwrap_err();

        assert_eq!(cert.to_string(), "certificate state is not a regular file");
        assert_eq!(
            account.to_string(),
            "certificate state is not a regular file"
        );
    }

    #[tokio::test]
    async fn store_cert_guarded_skips_write_when_unauthorized_and_persists_privately_when_authorized()
     {
        let tempdir = tempfile::tempdir().unwrap();
        let state_dir = tempdir.path().join("guarded-state");
        let cache = EndpointAcmeCache::new(state_dir.clone());
        let domains = vec!["app.example.test".to_owned()];
        let write_lock = std::sync::Arc::new(std::sync::Mutex::new(()));

        // 1. Unauthorized attempt creates neither the directory nor any cached certificate file.
        let wrote = cache
            .store_cert_guarded(
                &domains,
                DIRECTORY_URL,
                b"stale",
                write_lock.clone(),
                || false,
            )
            .await
            .unwrap();
        assert!(!wrote);
        assert!(
            !state_dir.exists(),
            "unauthorized guarded store must not touch disk"
        );

        // 2. Authorized attempt writes the certificate atomically with private mode 0600.
        let wrote = cache
            .store_cert_guarded(&domains, DIRECTORY_URL, b"v1", write_lock.clone(), || true)
            .await
            .unwrap();
        assert!(wrote);
        assert_eq!(
            cache.load_cert(&domains, DIRECTORY_URL).await.unwrap(),
            Some(b"v1".to_vec())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let written = names(&state_dir);
            assert_eq!(written.len(), 1, "{written:?}");
            let path = state_dir.join(written.first().unwrap());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // 3. Subsequent unauthorized attempt must NOT overwrite the existing cached certificate.
        let wrote = cache
            .store_cert_guarded(
                &domains,
                DIRECTORY_URL,
                b"stale-overwrite",
                write_lock,
                || false,
            )
            .await
            .unwrap();
        assert!(!wrote);
        assert_eq!(
            cache.load_cert(&domains, DIRECTORY_URL).await.unwrap(),
            Some(b"v1".to_vec()),
            "fenced write must preserve existing cached material"
        );
    }
}
