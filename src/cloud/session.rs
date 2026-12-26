use std::fmt;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, DirBuilder, File};
use std::future::Future;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::time::Duration;

use futures_util::FutureExt as _;
use serde::{Deserialize, Serialize};

use super::client::MAX_MANAGEMENT_RESPONSE_BYTES;
use super::device::SensitiveBytes;
use super::metadata::VerifiedMetadata;
use super::origin::ManagementOrigin;
use super::token::{AccessToken, VerifiedTokenResponse};
use crate::ControlAddress;
use crate::paths::{XdgPathError, default_management_session_dir};
use crate::private_permissions::{PRIVATE_DIRECTORY_MODE, PRIVATE_FILE_MODE};

/// On-disk schema version for stored management sessions.
pub const SESSION_SCHEMA_VERSION: u32 = 1;

/// Maximum serialized session file size (64 KiB), enforced on both save and load so a save can
/// never overwrite a valid session with an unreadable file.
pub const MAX_SESSION_FILE_BYTES: usize = MAX_MANAGEMENT_RESPONSE_BYTES;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One protected per-user, per-origin management session.
///
/// Binds the normalized management origin, issuer, paired Control address, and opaque bearer
/// token together with optional metadata returned by the management server.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub version: u32,
    pub origin: String,
    pub issuer: String,
    pub control: ControlAddress,
    pub access_token: AccessToken,
    pub scope: Option<String>,
    pub session_id: Option<String>,
    pub user_id: Option<String>,
    pub account_id: Option<String>,
    pub created_at: Option<String>,
}

impl StoredSession {
    /// Builds a [`StoredSession`] from a verified origin, verified OAuth metadata, and a verified
    /// opaque bearer token response.
    pub fn from_verified(
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        token: VerifiedTokenResponse,
    ) -> Self {
        Self {
            version: SESSION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: metadata.issuer.clone(),
            control: metadata.runewarp_control.clone(),
            access_token: token.access_token,
            scope: token.scope,
            session_id: token.session_id,
            user_id: token.user_id,
            account_id: token.account_id,
            created_at: token.created_at,
        }
    }
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredSession")
            .field("version", &self.version)
            .field("origin", &self.origin)
            .field("issuer", &self.issuer)
            .field("control", &self.control)
            .field("access_token", &self.access_token)
            .field("scope", &self.scope)
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("account_id", &self.account_id)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoredSession {
    version: u32,
    origin: String,
    issuer: String,
    control: String,
    access_token: AccessToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
}

/// Outcome of [`SessionStore::delete_if_matches`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionalDeleteOutcome {
    /// The stored session matched `expected_token` and was removed.
    Deleted,
    /// No stored session existed for the origin.
    NotFound,
    /// A newer session with a different token was stored and preserved.
    Replaced,
}

/// Exclusive per-origin advisory file lock guard held while reading, writing, or deleting a
/// stored session.
#[derive(Debug)]
pub struct SessionLockGuard {
    _file: File,
    #[cfg(unix)]
    dir_file: File,
}

/// Protected per-user, per-origin management session store.
///
/// Keeps human management sessions in a dedicated owner-only directory (`0700` directory, `0600`
/// files on Unix), refuses symlinks via `O_NOFOLLOW` descriptor-relative opens and refuses loose
/// permissions without auto-chmod, and serializes replacement under an exclusive advisory file
/// lock with atomic write + sync + rename.
#[derive(Clone, Debug)]
pub struct SessionStore {
    root: PathBuf,
}

impl SessionStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn open_default() -> Result<Self, SessionStoreError> {
        let root = default_management_session_dir().map_err(SessionStoreError::ResolvePath)?;
        Ok(Self::new(root))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn session_filename(origin: &ManagementOrigin) -> String {
        format!("{}_{}.json", origin.host(), origin.port())
    }

    fn lock_filename(origin: &ManagementOrigin) -> String {
        format!("{}_{}.lock", origin.host(), origin.port())
    }

    /// Deterministic per-origin session file path inside the store directory.
    ///
    /// DNS hostnames never contain `_`, so `<host>_<port>.json` is injective and portable.
    pub fn session_path(&self, origin: &ManagementOrigin) -> PathBuf {
        self.root.join(Self::session_filename(origin))
    }

    /// Deterministic per-origin advisory lock file path inside the store directory.
    pub fn lock_path(&self, origin: &ManagementOrigin) -> PathBuf {
        self.root.join(Self::lock_filename(origin))
    }

    /// Acquires an exclusive advisory lock for `origin`, ensuring the store directory and lock
    /// file exist with owner-only permissions and no symlinks.
    pub fn lock_origin(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<SessionLockGuard, SessionStoreError> {
        let lock_name = Self::lock_filename(origin);
        let lock_path = self.root.join(&lock_name);
        #[cfg(unix)]
        {
            let dir_file = ensure_and_open_protected_directory_unix(&self.root)?;
            let file = open_protected_lock_file_unix(&dir_file, &lock_name, &lock_path)?;
            file.lock().map_err(|source| SessionStoreError::Io {
                path: lock_path,
                source,
            })?;
            Ok(SessionLockGuard {
                _file: file,
                dir_file,
            })
        }
        #[cfg(not(unix))]
        {
            ensure_protected_directory_non_unix(&self.root)?;
            let file = open_protected_lock_file_non_unix(&lock_path)?;
            file.lock().map_err(|source| SessionStoreError::Io {
                path: lock_path,
                source,
            })?;
            Ok(SessionLockGuard { _file: file })
        }
    }

    /// Attempts to acquire the exclusive advisory lock for `origin` without blocking.
    ///
    /// Returns `Ok(None)` when another process currently holds the lock.
    pub fn try_lock_origin(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<Option<SessionLockGuard>, SessionStoreError> {
        let lock_name = Self::lock_filename(origin);
        let lock_path = self.root.join(&lock_name);
        #[cfg(unix)]
        {
            let dir_file = ensure_and_open_protected_directory_unix(&self.root)?;
            let file = open_protected_lock_file_unix(&dir_file, &lock_name, &lock_path)?;
            match file.try_lock() {
                Ok(()) => Ok(Some(SessionLockGuard {
                    _file: file,
                    dir_file,
                })),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(source)) => Err(SessionStoreError::Io {
                    path: lock_path,
                    source,
                }),
            }
        }
        #[cfg(not(unix))]
        {
            ensure_protected_directory_non_unix(&self.root)?;
            let file = open_protected_lock_file_non_unix(&lock_path)?;
            match file.try_lock() {
                Ok(()) => Ok(Some(SessionLockGuard { _file: file })),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(source)) => Err(SessionStoreError::Io {
                    path: lock_path,
                    source,
                }),
            }
        }
    }

    /// Atomically saves or replaces the stored session for `origin` under an exclusive lock.
    pub fn save(
        &self,
        origin: &ManagementOrigin,
        session: &StoredSession,
    ) -> Result<PathBuf, SessionStoreError> {
        let bytes = serialize_and_validate_session(origin, session)?;
        let lock = self.lock_origin(origin)?;
        self.commit_locked(&lock, origin, bytes.as_slice(), || false)
    }

    /// Atomically saves or replaces the stored session for `origin` while keeping `cancel` active
    /// during lock acquisition and immediately before committing the atomic rename.
    pub async fn save_with_cancel<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        session: &StoredSession,
        cancel: CancelFut,
    ) -> Result<PathBuf, SessionStoreError>
    where
        CancelFut: Future<Output = ()>,
    {
        let bytes = serialize_and_validate_session(origin, session)?;
        let mut cancel = Box::pin(cancel);

        let lock = loop {
            if cancel.as_mut().now_or_never().is_some() {
                return Err(SessionStoreError::Cancelled);
            }
            if let Some(guard) = self.try_lock_origin(origin)? {
                break guard;
            }
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(SessionStoreError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        };

        self.commit_locked(&lock, origin, bytes.as_slice(), || {
            cancel.as_mut().now_or_never().is_some()
        })
    }

    fn commit_locked(
        &self,
        lock: &SessionLockGuard,
        origin: &ManagementOrigin,
        contents: &[u8],
        pre_commit_cancelled: impl FnMut() -> bool,
    ) -> Result<PathBuf, SessionStoreError> {
        let session_name = Self::session_filename(origin);
        let session_path = self.root.join(&session_name);

        #[cfg(unix)]
        {
            verify_existing_session_file_unix(&lock.dir_file, &session_name, &session_path)?;
            write_protected_file_atomically_unix(
                &lock.dir_file,
                &self.root,
                &session_name,
                &session_path,
                contents,
                pre_commit_cancelled,
            )?;
        }

        #[cfg(not(unix))]
        {
            let _ = lock;
            check_existing_protected_file_non_unix(&session_path)?;
            write_protected_file_atomically_non_unix(
                &self.root,
                &session_path,
                contents,
                pre_commit_cancelled,
            )?;
        }

        Ok(session_path)
    }

    /// Loads the stored session for `origin` if present, refusing symlinks and loose permissions.
    pub fn load(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<Option<StoredSession>, SessionStoreError> {
        let session_name = Self::session_filename(origin);
        let path = self.root.join(&session_name);

        #[cfg(unix)]
        let file = {
            let Some(dir_file) = open_existing_protected_directory_unix(&self.root)? else {
                return Ok(None);
            };
            let Some(file) = open_existing_protected_file_unix(&dir_file, &session_name, &path)?
            else {
                return Ok(None);
            };
            file
        };

        #[cfg(not(unix))]
        let file = {
            match fs::symlink_metadata(&self.root) {
                Ok(metadata) => {
                    verify_protected_directory_metadata_non_unix(&self.root, &metadata)?
                }
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(source) => {
                    return Err(SessionStoreError::Io {
                        path: self.root.clone(),
                        source,
                    });
                }
            }
            match fs::symlink_metadata(&path) {
                Ok(metadata) => verify_protected_file_metadata_non_unix(&path, &metadata)?,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(source) => return Err(SessionStoreError::Io { path, source }),
            }
            File::open(&path).map_err(|source| SessionStoreError::Io {
                path: path.clone(),
                source,
            })?
        };

        load_session_from_file(file, &path, origin).map(Some)
    }

    /// Deletes the stored session for `origin` under an exclusive lock ONLY if the stored
    /// session's access token still matches `expected_token`.
    ///
    /// Rereads the stored session under the origin lock so a concurrent `runewarp cloud login`
    /// replacement is never deleted by an older logout finishing later.
    pub fn delete_if_matches(
        &self,
        origin: &ManagementOrigin,
        expected_token: &AccessToken,
    ) -> Result<ConditionalDeleteOutcome, SessionStoreError> {
        let session_name = Self::session_filename(origin);
        let path = self.root.join(&session_name);

        #[cfg(unix)]
        {
            if open_existing_protected_directory_unix(&self.root)?.is_none() {
                return Ok(ConditionalDeleteOutcome::NotFound);
            }
            let lock = self.lock_origin(origin)?;
            let Some(file) =
                open_existing_protected_file_unix(&lock.dir_file, &session_name, &path)?
            else {
                return Ok(ConditionalDeleteOutcome::NotFound);
            };
            let current = load_session_from_file(file, &path, origin)?;
            if &current.access_token != expected_token {
                return Ok(ConditionalDeleteOutcome::Replaced);
            }
            rustix::fs::unlinkat(&lock.dir_file, &session_name, rustix::fs::AtFlags::empty())
                .map_err(|errno| SessionStoreError::Io {
                    path,
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                })?;
            let _ = lock.dir_file.sync_all();
            Ok(ConditionalDeleteOutcome::Deleted)
        }

        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(&self.root) {
                Ok(metadata) => {
                    verify_protected_directory_metadata_non_unix(&self.root, &metadata)?
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok(ConditionalDeleteOutcome::NotFound);
                }
                Err(source) => {
                    return Err(SessionStoreError::Io {
                        path: self.root.clone(),
                        source,
                    });
                }
            }
            let _lock = self.lock_origin(origin)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) => verify_protected_file_metadata_non_unix(&path, &metadata)?,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok(ConditionalDeleteOutcome::NotFound);
                }
                Err(source) => return Err(SessionStoreError::Io { path, source }),
            }
            let file = File::open(&path).map_err(|source| SessionStoreError::Io {
                path: path.clone(),
                source,
            })?;
            let current = load_session_from_file(file, &path, origin)?;
            if &current.access_token != expected_token {
                return Ok(ConditionalDeleteOutcome::Replaced);
            }
            fs::remove_file(&path).map_err(|source| SessionStoreError::Io { path, source })?;
            Ok(ConditionalDeleteOutcome::Deleted)
        }
    }

    /// Deletes the stored session for `origin` under an exclusive lock. Returns `true` if a
    /// session file existed and was removed.
    pub fn delete(&self, origin: &ManagementOrigin) -> Result<bool, SessionStoreError> {
        let session_name = Self::session_filename(origin);
        let path = self.root.join(&session_name);

        #[cfg(unix)]
        {
            if open_existing_protected_directory_unix(&self.root)?.is_none() {
                return Ok(false);
            }
            let lock = self.lock_origin(origin)?;
            if open_existing_protected_file_unix(&lock.dir_file, &session_name, &path)?.is_none() {
                return Ok(false);
            }
            rustix::fs::unlinkat(&lock.dir_file, &session_name, rustix::fs::AtFlags::empty())
                .map_err(|errno| SessionStoreError::Io {
                    path,
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                })?;
            Ok(true)
        }

        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(&self.root) {
                Ok(metadata) => {
                    verify_protected_directory_metadata_non_unix(&self.root, &metadata)?
                }
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                Err(source) => {
                    return Err(SessionStoreError::Io {
                        path: self.root.clone(),
                        source,
                    });
                }
            }
            let _lock = self.lock_origin(origin)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) => verify_protected_file_metadata_non_unix(&path, &metadata)?,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                Err(source) => return Err(SessionStoreError::Io { path, source }),
            }
            fs::remove_file(&path).map_err(|source| SessionStoreError::Io { path, source })?;
            Ok(true)
        }
    }
}

fn load_session_from_file(
    file: File,
    path: &Path,
    origin: &ManagementOrigin,
) -> Result<StoredSession, SessionStoreError> {
    let bytes = read_sensitive_bounded(file, path, MAX_SESSION_FILE_BYTES)?;

    let raw: RawStoredSession = serde_json::from_slice(bytes.as_slice()).map_err(|_| {
        SessionStoreError::InvalidSession {
            path: path.to_path_buf(),
            reason: "invalid session JSON",
        }
    })?;

    if raw.version != SESSION_SCHEMA_VERSION {
        return Err(SessionStoreError::InvalidSession {
            path: path.to_path_buf(),
            reason: "unsupported session schema version",
        });
    }

    let control =
        ControlAddress::parse(&raw.control).map_err(|_| SessionStoreError::InvalidSession {
            path: path.to_path_buf(),
            reason: "invalid stored Control address",
        })?;
    raw.access_token
        .validate()
        .map_err(|_| SessionStoreError::InvalidSession {
            path: path.to_path_buf(),
            reason: "invalid stored access_token",
        })?;

    let session = StoredSession {
        version: raw.version,
        origin: raw.origin,
        issuer: raw.issuer,
        control,
        access_token: raw.access_token,
        scope: raw.scope,
        session_id: raw.session_id,
        user_id: raw.user_id,
        account_id: raw.account_id,
        created_at: raw.created_at,
    };
    validate_session_binding(origin, &session).map_err(|_| SessionStoreError::InvalidSession {
        path: path.to_path_buf(),
        reason: "stored session does not match requested management origin",
    })?;

    Ok(session)
}

fn serialize_and_validate_session(
    origin: &ManagementOrigin,
    session: &StoredSession,
) -> Result<SensitiveBytes, SessionStoreError> {
    validate_session_binding(origin, session)?;

    let raw = RawStoredSession {
        version: session.version,
        origin: session.origin.clone(),
        issuer: session.issuer.clone(),
        control: session.control.to_string(),
        access_token: session.access_token.clone(),
        scope: session.scope.clone(),
        session_id: session.session_id.clone(),
        user_id: session.user_id.clone(),
        account_id: session.account_id.clone(),
        created_at: session.created_at.clone(),
    };
    let mut bytes = SensitiveBytes::empty();
    serde_json::to_writer(&mut bytes, &raw).map_err(|_| SessionStoreError::SerializeSession)?;
    if bytes.len() > MAX_SESSION_FILE_BYTES {
        return Err(SessionStoreError::SessionTooLarge {
            limit: MAX_SESSION_FILE_BYTES,
        });
    }
    Ok(bytes)
}

fn read_sensitive_bounded(
    mut file: File,
    path: &Path,
    limit: usize,
) -> Result<SensitiveBytes, SessionStoreError> {
    let mut bytes = SensitiveBytes::empty();
    let mut chunk = [0u8; 4096];
    loop {
        let read_result = file.read(&mut chunk);
        match read_result {
            Ok(0) => {
                chunk.fill(0);
                compiler_fence(Ordering::SeqCst);
                return Ok(bytes);
            }
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                chunk[..n].fill(0);
                compiler_fence(Ordering::SeqCst);
                if bytes.len() > limit {
                    return Err(SessionStoreError::InvalidSession {
                        path: path.to_path_buf(),
                        reason: "session file exceeds maximum size",
                    });
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                chunk.fill(0);
                compiler_fence(Ordering::SeqCst);
                return Err(SessionStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
}

fn validate_session_binding(
    origin: &ManagementOrigin,
    session: &StoredSession,
) -> Result<(), SessionStoreError> {
    if session.version != SESSION_SCHEMA_VERSION
        || session.origin != origin.authority()
        || session.issuer != origin.https_origin()
        || &session.control != origin.expected_control_address()
    {
        return Err(SessionStoreError::OriginMismatch {
            expected: origin.authority(),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn verify_dir_fd_permissions(path: &Path, dir_file: &File) -> Result<(), SessionStoreError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = dir_file
        .metadata()
        .map_err(|source| SessionStoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !metadata.is_dir() {
        return Err(SessionStoreError::NotADirectory {
            path: path.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(SessionStoreError::LoosePermissions {
            path: path.to_path_buf(),
            mode,
            expected_mode: PRIVATE_DIRECTORY_MODE,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn verify_file_fd_permissions(path: &Path, file: &File) -> Result<(), SessionStoreError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = file.metadata().map_err(|source| SessionStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(SessionStoreError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(SessionStoreError::LoosePermissions {
            path: path.to_path_buf(),
            mode,
            expected_mode: PRIVATE_FILE_MODE,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn classify_dir_open_error(dir: &Path, errno: rustix::io::Errno) -> SessionStoreError {
    if errno == rustix::io::Errno::LOOP {
        return SessionStoreError::SymlinkNotAllowed {
            path: dir.to_path_buf(),
        };
    }
    if errno == rustix::io::Errno::NOTDIR {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return SessionStoreError::SymlinkNotAllowed {
                path: dir.to_path_buf(),
            };
        }
        return SessionStoreError::NotADirectory {
            path: dir.to_path_buf(),
        };
    }
    SessionStoreError::Io {
        path: dir.to_path_buf(),
        source: io::Error::from_raw_os_error(errno.raw_os_error()),
    }
}

#[cfg(unix)]
fn open_existing_protected_directory_unix(dir: &Path) -> Result<Option<File>, SessionStoreError> {
    use rustix::fs::{CWD, Mode, OFlags, openat};

    match openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            verify_dir_fd_permissions(dir, &file)?;
            Ok(Some(file))
        }
        Err(errno) if errno == rustix::io::Errno::NOENT => Ok(None),
        Err(errno) => Err(classify_dir_open_error(dir, errno)),
    }
}

#[cfg(unix)]
fn ensure_and_open_protected_directory_unix(dir: &Path) -> Result<File, SessionStoreError> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, openat};
    use std::os::unix::fs::DirBuilderExt;

    if let Some(existing) = open_existing_protected_directory_unix(dir)? {
        return Ok(existing);
    }

    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| SessionStoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut builder = DirBuilder::new();
    builder.mode(PRIVATE_DIRECTORY_MODE);
    let created_by_us = match builder.create(dir) {
        Ok(()) => true,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => false,
        Err(source) => {
            return Err(SessionStoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };

    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| classify_dir_open_error(dir, errno))?;

    if created_by_us {
        // Set exact 0700 on the opened directory descriptor (never path-based) so umask never
        // alters a freshly created store directory.
        fchmod(&fd, Mode::from_raw_mode(PRIVATE_DIRECTORY_MODE as _)).map_err(|errno| {
            SessionStoreError::Io {
                path: dir.to_path_buf(),
                source: io::Error::from_raw_os_error(errno.raw_os_error()),
            }
        })?;
    }

    let file = File::from(fd);
    verify_dir_fd_permissions(dir, &file)?;
    Ok(file)
}

#[cfg(unix)]
fn open_protected_lock_file_unix(
    dir_file: &File,
    lock_name: &str,
    lock_path: &Path,
) -> Result<File, SessionStoreError> {
    use rustix::fs::{Mode, OFlags, fchmod, openat};

    for _ in 0..4 {
        match openat(
            dir_file,
            lock_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(PRIVATE_FILE_MODE as _),
        ) {
            Ok(fd) => {
                fchmod(&fd, Mode::from_raw_mode(PRIVATE_FILE_MODE as _)).map_err(|errno| {
                    SessionStoreError::Io {
                        path: lock_path.to_path_buf(),
                        source: io::Error::from_raw_os_error(errno.raw_os_error()),
                    }
                })?;
                let file = File::from(fd);
                verify_file_fd_permissions(lock_path, &file)?;
                return Ok(file);
            }
            Err(errno) if errno == rustix::io::Errno::EXIST => {
                match openat(
                    dir_file,
                    lock_name,
                    OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                ) {
                    Ok(fd) => {
                        let file = File::from(fd);
                        verify_file_fd_permissions(lock_path, &file)?;
                        return Ok(file);
                    }
                    Err(open_err) if open_err == rustix::io::Errno::NOENT => continue,
                    Err(open_err) if open_err == rustix::io::Errno::LOOP => {
                        return Err(SessionStoreError::SymlinkNotAllowed {
                            path: lock_path.to_path_buf(),
                        });
                    }
                    Err(open_err) => {
                        return Err(SessionStoreError::Io {
                            path: lock_path.to_path_buf(),
                            source: io::Error::from_raw_os_error(open_err.raw_os_error()),
                        });
                    }
                }
            }
            Err(errno) if errno == rustix::io::Errno::LOOP => {
                return Err(SessionStoreError::SymlinkNotAllowed {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(errno) => {
                return Err(SessionStoreError::Io {
                    path: lock_path.to_path_buf(),
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                });
            }
        }
    }

    Err(SessionStoreError::Io {
        path: lock_path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to open protected session lock file after concurrent creation",
        ),
    })
}

#[cfg(unix)]
fn open_existing_protected_file_unix(
    dir_file: &File,
    filename: &str,
    path: &Path,
) -> Result<Option<File>, SessionStoreError> {
    use rustix::fs::{Mode, OFlags, openat};

    match openat(
        dir_file,
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            verify_file_fd_permissions(path, &file)?;
            Ok(Some(file))
        }
        Err(errno) if errno == rustix::io::Errno::NOENT => Ok(None),
        Err(errno) if errno == rustix::io::Errno::LOOP => {
            Err(SessionStoreError::SymlinkNotAllowed {
                path: path.to_path_buf(),
            })
        }
        Err(errno) => Err(SessionStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(errno.raw_os_error()),
        }),
    }
}

#[cfg(unix)]
fn verify_existing_session_file_unix(
    dir_file: &File,
    session_name: &str,
    session_path: &Path,
) -> Result<(), SessionStoreError> {
    let _ = open_existing_protected_file_unix(dir_file, session_name, session_path)?;
    Ok(())
}

#[cfg(unix)]
fn write_protected_file_atomically_unix(
    dir_file: &File,
    dir_path: &Path,
    session_name: &str,
    session_path: &Path,
    contents: &[u8],
    mut pre_commit_cancelled: impl FnMut() -> bool,
) -> Result<(), SessionStoreError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, renameat, unlinkat};

    for _ in 0..16 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".{session_name}.runewarp-tmp-{}-{seq}", std::process::id());
        let temp_path = dir_path.join(&temp_name);

        let fd = match openat(
            dir_file,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(PRIVATE_FILE_MODE as _),
        ) {
            Ok(fd) => fd,
            Err(errno) if errno == rustix::io::Errno::EXIST => continue,
            Err(errno) => {
                return Err(SessionStoreError::Io {
                    path: temp_path,
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                });
            }
        };

        let write_result = (|| -> io::Result<()> {
            fchmod(&fd, Mode::from_raw_mode(PRIVATE_FILE_MODE as _))
                .map_err(|errno| io::Error::from_raw_os_error(errno.raw_os_error()))?;
            let mut file = File::from(fd);
            file.write_all(contents)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(source) = write_result {
            let _ = unlinkat(dir_file, &temp_name, AtFlags::empty());
            return Err(SessionStoreError::Io {
                path: temp_path,
                source,
            });
        }

        if pre_commit_cancelled() {
            let _ = unlinkat(dir_file, &temp_name, AtFlags::empty());
            return Err(SessionStoreError::Cancelled);
        }

        if let Err(errno) = renameat(dir_file, &temp_name, dir_file, session_name) {
            let _ = unlinkat(dir_file, &temp_name, AtFlags::empty());
            return Err(SessionStoreError::Io {
                path: session_path.to_path_buf(),
                source: io::Error::from_raw_os_error(errno.raw_os_error()),
            });
        }

        let _ = dir_file.sync_all();
        return Ok(());
    }

    Err(SessionStoreError::Io {
        path: session_path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate a unique temporary file for atomic session replacement",
        ),
    })
}

#[cfg(not(unix))]
fn ensure_protected_directory_non_unix(dir: &Path) -> Result<(), SessionStoreError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => return verify_protected_directory_metadata_non_unix(dir, &metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(SessionStoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| SessionStoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    match DirBuilder::new().create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(SessionStoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    let metadata = fs::symlink_metadata(dir).map_err(|source| SessionStoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    verify_protected_directory_metadata_non_unix(dir, &metadata)
}

#[cfg(not(unix))]
fn verify_protected_directory_metadata_non_unix(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), SessionStoreError> {
    if metadata.file_type().is_symlink() {
        return Err(SessionStoreError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_dir() {
        return Err(SessionStoreError::NotADirectory {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_existing_protected_file_non_unix(path: &Path) -> Result<(), SessionStoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => verify_protected_file_metadata_non_unix(path, &metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(SessionStoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(not(unix))]
fn verify_protected_file_metadata_non_unix(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), SessionStoreError> {
    if metadata.file_type().is_symlink() {
        return Err(SessionStoreError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_file() {
        return Err(SessionStoreError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_protected_lock_file_non_unix(path: &Path) -> Result<File, SessionStoreError> {
    for _ in 0..4 {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                verify_protected_file_metadata_non_unix(path, &metadata)?;
                return OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|source| SessionStoreError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(path)
                {
                    Ok(file) => return Ok(file),
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                    Err(source) => {
                        return Err(SessionStoreError::Io {
                            path: path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(source) => {
                return Err(SessionStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Err(SessionStoreError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to open protected session lock file after concurrent creation",
        ),
    })
}

#[cfg(not(unix))]
fn write_protected_file_atomically_non_unix(
    dir: &Path,
    dest: &Path,
    contents: &[u8],
    mut pre_commit_cancelled: impl FnMut() -> bool,
) -> Result<(), SessionStoreError> {
    let filename = dest
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session".to_owned());

    for _ in 0..16 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = dir.join(format!(
            ".{filename}.runewarp-tmp-{}-{seq}",
            std::process::id()
        ));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SessionStoreError::Io {
                    path: temp_path,
                    source,
                });
            }
        };

        let write_result = (|| -> io::Result<()> {
            file.write_all(contents)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);

        if let Err(source) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(SessionStoreError::Io {
                path: temp_path,
                source,
            });
        }

        if pre_commit_cancelled() {
            let _ = fs::remove_file(&temp_path);
            return Err(SessionStoreError::Cancelled);
        }

        if let Err(source) = fs::rename(&temp_path, dest) {
            let _ = fs::remove_file(&temp_path);
            return Err(SessionStoreError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }

        return Ok(());
    }

    Err(SessionStoreError::Io {
        path: dest.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate a unique temporary file for atomic session replacement",
        ),
    })
}

/// Errors returned by [`SessionStore`].
#[derive(Debug)]
pub enum SessionStoreError {
    ResolvePath(XdgPathError),
    Cancelled,
    SymlinkNotAllowed {
        path: PathBuf,
    },
    NotADirectory {
        path: PathBuf,
    },
    NotARegularFile {
        path: PathBuf,
    },
    LoosePermissions {
        path: PathBuf,
        mode: u32,
        expected_mode: u32,
    },
    OriginMismatch {
        expected: String,
    },
    SessionTooLarge {
        limit: usize,
    },
    SerializeSession,
    InvalidSession {
        path: PathBuf,
        reason: &'static str,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for SessionStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResolvePath(error) => write!(formatter, "{error}"),
            Self::Cancelled => formatter.write_str("device authorization cancelled"),
            Self::SymlinkNotAllowed { path } => write!(
                formatter,
                "refusing symlink at protected management session path {}",
                path.display()
            ),
            Self::NotADirectory { path } => write!(
                formatter,
                "protected management session directory {} is not a directory",
                path.display()
            ),
            Self::NotARegularFile { path } => write!(
                formatter,
                "protected management session path {} is not a regular file",
                path.display()
            ),
            Self::LoosePermissions {
                path,
                mode,
                expected_mode,
            } => write!(
                formatter,
                "refusing management session path {} because group or others have access (mode {mode:04o}); restrict it with `chmod {expected_mode:o}`",
                path.display()
            ),
            Self::OriginMismatch { expected } => write!(
                formatter,
                "management session does not match expected origin `{expected}`"
            ),
            Self::SessionTooLarge { limit } => write!(
                formatter,
                "management session exceeds the {limit}-byte storage limit"
            ),
            Self::SerializeSession => formatter.write_str("failed to serialize management session"),
            Self::InvalidSession { path, reason } => write!(
                formatter,
                "stored management session {} is invalid: {reason}",
                path.display()
            ),
            Self::Io { path, source } => write!(
                formatter,
                "management session storage error at {}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for SessionStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ResolvePath(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::thread;

    use tempfile::tempdir;

    use super::{
        MAX_SESSION_FILE_BYTES, SESSION_SCHEMA_VERSION, SessionStore, SessionStoreError,
        StoredSession,
    };
    use crate::cloud::{AccessToken, ManagementOrigin};

    fn origin(raw: &str) -> ManagementOrigin {
        ManagementOrigin::parse(raw).unwrap()
    }

    fn make_session(origin: &ManagementOrigin, token: &str) -> StoredSession {
        StoredSession {
            version: SESSION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: origin.https_origin(),
            control: origin.expected_control_address().clone(),
            access_token: AccessToken::new(token.to_owned()).unwrap(),
            scope: Some("management".to_owned()),
            session_id: Some("sess_1".to_owned()),
            user_id: Some("usr_1".to_owned()),
            account_id: Some("acct_1".to_owned()),
            created_at: Some("2026-12-26T05:00:00Z".to_owned()),
        }
    }

    #[test]
    fn saves_loads_replaces_and_deletes_per_origin_sessions_without_leaking_token_in_debug() {
        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("management"));
        let prod = origin("cloud.example.test");
        let staging = origin("cloud.staging.example.test:8443");

        let secret = "rw_tok_super_secret_store_test";
        let prod_session = make_session(&prod, secret);
        let debug = format!("{prod_session:?}");
        assert!(!debug.contains(secret), "token leaked in Debug: {debug}");
        assert!(debug.contains("[redacted]"), "{debug}");

        assert!(store.load(&prod).unwrap().is_none());

        store.save(&prod, &prod_session).unwrap();
        store
            .save(&staging, &make_session(&staging, "rw_tok_staging"))
            .unwrap();

        let loaded_prod = store.load(&prod).unwrap().unwrap();
        assert_eq!(loaded_prod.access_token.expose_secret(), secret);
        assert_eq!(loaded_prod.issuer, "https://cloud.example.test");
        assert_eq!(loaded_prod.control.to_string(), "control.example.test");

        let loaded_staging = store.load(&staging).unwrap().unwrap();
        assert_eq!(
            loaded_staging.access_token.expose_secret(),
            "rw_tok_staging"
        );

        // Replace prod session atomically.
        store
            .save(&prod, &make_session(&prod, "rw_tok_replacement"))
            .unwrap();
        assert_eq!(
            store
                .load(&prod)
                .unwrap()
                .unwrap()
                .access_token
                .expose_secret(),
            "rw_tok_replacement"
        );
        // Staging session is untouched.
        assert_eq!(
            store
                .load(&staging)
                .unwrap()
                .unwrap()
                .access_token
                .expose_secret(),
            "rw_tok_staging"
        );

        assert!(store.delete(&prod).unwrap());
        assert!(store.load(&prod).unwrap().is_none());
        assert!(!store.delete(&prod).unwrap());
    }

    #[test]
    fn refuses_oversized_session_before_writing_and_preserves_prior_session() {
        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("management"));
        let origin = origin("cloud.example.test");

        store
            .save(&origin, &make_session(&origin, "rw_tok_valid_prior"))
            .unwrap();

        let mut oversized = make_session(&origin, "rw_tok_oversized");
        oversized.scope = Some("a".repeat(MAX_SESSION_FILE_BYTES + 1));

        let err = store.save(&origin, &oversized).unwrap_err();
        assert!(matches!(
            err,
            SessionStoreError::SessionTooLarge {
                limit: MAX_SESSION_FILE_BYTES
            }
        ));
        assert_eq!(
            store
                .load(&origin)
                .unwrap()
                .unwrap()
                .access_token
                .expose_secret(),
            "rw_tok_valid_prior"
        );
    }

    #[cfg(unix)]
    #[test]
    fn creates_0700_dir_and_0600_files_under_umask_022_and_000() {
        crate::private_permissions::test_support::run_under_umasks(
            "cloud::session::tests::creates_0700_dir_and_0600_files_under_umask_022_and_000",
            || {
                let dir = tempdir().unwrap();
                let root = dir.path().join("management");
                let store = SessionStore::new(root.clone());
                let origin = origin("cloud.example.test:8443");

                let path = store
                    .save(&origin, &make_session(&origin, "rw_tok_umask"))
                    .unwrap();

                let dir_mode = fs::symlink_metadata(&root).unwrap().permissions().mode() & 0o7777;
                let file_mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777;
                let lock_mode = fs::symlink_metadata(store.lock_path(&origin))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777;

                assert_eq!(dir_mode, 0o700, "directory mode must be 0700");
                assert_eq!(file_mode, 0o600, "session file mode must be 0600");
                assert_eq!(lock_mode, 0o600, "lock file mode must be 0600");
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_for_directory_lock_and_session_file() {
        let dir = tempdir().unwrap();
        let origin = origin("cloud.example.test");
        let session = make_session(&origin, "rw_tok_symlink");

        // 1. Directory symlink (refused by O_NOFOLLOW | O_DIRECTORY)
        let real_dir = dir.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let dir_link = dir.path().join("management_link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        let link_store = SessionStore::new(dir_link);
        assert!(matches!(
            link_store.save(&origin, &session),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
        assert!(matches!(
            link_store.load(&origin),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
        assert!(matches!(
            link_store.delete(&origin),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));

        // 2. Session file symlink (refused by openat O_NOFOLLOW)
        let store_dir = dir.path().join("management_file_link");
        fs::create_dir(&store_dir).unwrap();
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let store = SessionStore::new(store_dir);
        let decoy = dir.path().join("decoy.json");
        fs::write(&decoy, b"decoy").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&decoy, store.session_path(&origin)).unwrap();
        assert!(matches!(
            store.save(&origin, &session),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
        assert!(matches!(
            store.load(&origin),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
        assert!(matches!(
            store.delete(&origin),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
        assert_eq!(fs::read(&decoy).unwrap(), b"decoy");

        // 3. Dangling session file symlink
        let dangling_dir = dir.path().join("management_dangling_link");
        fs::create_dir(&dangling_dir).unwrap();
        fs::set_permissions(&dangling_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let dangling_store = SessionStore::new(dangling_dir);
        std::os::unix::fs::symlink(
            dir.path().join("nonexistent.json"),
            dangling_store.session_path(&origin),
        )
        .unwrap();
        assert!(matches!(
            dangling_store.save(&origin, &session),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));

        // 4. Lock file symlink (refused by openat O_NOFOLLOW)
        let lock_store_dir = dir.path().join("management_lock_link");
        fs::create_dir(&lock_store_dir).unwrap();
        fs::set_permissions(&lock_store_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_store = SessionStore::new(lock_store_dir);
        std::os::unix::fs::symlink(&decoy, lock_store.lock_path(&origin)).unwrap();
        assert!(matches!(
            lock_store.save(&origin, &session),
            Err(SessionStoreError::SymlinkNotAllowed { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_loose_permissions_on_directory_and_session_file_without_auto_chmod() {
        let dir = tempdir().unwrap();
        let origin = origin("cloud.example.test");
        let session = make_session(&origin, "rw_tok_loose");

        // 1. Loose directory (0755)
        let loose_dir = dir.path().join("loose_dir");
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let store = SessionStore::new(loose_dir.clone());
        let err = store.save(&origin, &session).unwrap_err();
        assert!(matches!(
            err,
            SessionStoreError::LoosePermissions {
                mode: 0o755,
                expected_mode: 0o700,
                ..
            }
        ));
        assert!(err.to_string().contains("chmod 700"), "{err}");
        assert_eq!(
            fs::symlink_metadata(&loose_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755,
            "must never auto-chmod existing directory"
        );

        // 2. Loose session file (0644) inside valid 0700 directory
        let ok_dir = dir.path().join("ok_dir");
        let ok_store = SessionStore::new(ok_dir);
        let session_path = ok_store.save(&origin, &session).unwrap();
        fs::set_permissions(&session_path, fs::Permissions::from_mode(0o644)).unwrap();

        let err = ok_store.save(&origin, &session).unwrap_err();
        assert!(matches!(
            err,
            SessionStoreError::LoosePermissions {
                mode: 0o644,
                expected_mode: 0o600,
                ..
            }
        ));
        assert!(err.to_string().contains("chmod 600"), "{err}");
        assert!(matches!(
            ok_store.load(&origin),
            Err(SessionStoreError::LoosePermissions {
                mode: 0o644,
                expected_mode: 0o600,
                ..
            })
        ));
        assert_eq!(
            fs::symlink_metadata(&session_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644,
            "must never auto-chmod existing session file"
        );
    }

    #[tokio::test]
    async fn save_with_cancel_cancels_while_lock_is_held_and_preserves_prior_session() {
        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("management"));
        let origin = origin("cloud.example.test");
        store
            .save(&origin, &make_session(&origin, "rw_tok_held_prior"))
            .unwrap();

        let _held_lock = store.lock_origin(&origin).unwrap();
        let err = store
            .save_with_cancel(
                &origin,
                &make_session(&origin, "rw_tok_should_not_commit"),
                async {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SessionStoreError::Cancelled));
        drop(_held_lock);

        assert_eq!(
            store
                .load(&origin)
                .unwrap()
                .unwrap()
                .access_token
                .expose_secret(),
            "rw_tok_held_prior"
        );
    }

    #[test]
    fn concurrent_writers_serialize_under_lock_without_corrupting_session() {
        let dir = tempdir().unwrap();
        let store = Arc::new(SessionStore::new(dir.path().join("management")));
        let origin = Arc::new(origin("cloud.example.test"));

        let mut handles = Vec::new();
        for worker in 0..8 {
            let store = Arc::clone(&store);
            let origin = Arc::clone(&origin);
            handles.push(thread::spawn(move || {
                for iter in 0..10 {
                    let token = format!("rw_tok_worker_{worker}_iter_{iter}");
                    let session = make_session(&origin, &token);
                    store.save(&origin, &session).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let loaded = store.load(&origin).unwrap().unwrap();
        assert!(
            loaded
                .access_token
                .expose_secret()
                .starts_with("rw_tok_worker_"),
            "unexpected final token"
        );
        // No leftover temp files in directory.
        let temps = fs::read_dir(store.root())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains("runewarp-tmp"))
            .count();
        assert_eq!(temps, 0, "leftover temp files found");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_fifo_at_session_and_lock_paths_without_blocking() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("management"));
        let origin = origin("cloud.example.test");
        fs::create_dir_all(store.root()).unwrap();
        fs::set_permissions(store.root(), fs::Permissions::from_mode(0o700)).unwrap();

        let session_path = store.session_path(&origin);
        let mkfifo_status = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&session_path)
            .status()
            .unwrap();
        assert!(mkfifo_status.success(), "mkfifo for session path failed");

        assert!(matches!(
            store.load(&origin).unwrap_err(),
            SessionStoreError::NotARegularFile { .. }
        ));
        assert!(matches!(
            store
                .save(&origin, &make_session(&origin, "rw_tok_fifo"))
                .unwrap_err(),
            SessionStoreError::NotARegularFile { .. }
        ));
        assert!(matches!(
            store.delete(&origin).unwrap_err(),
            SessionStoreError::NotARegularFile { .. }
        ));
        fs::remove_file(&session_path).unwrap();

        let lock_path = store.lock_path(&origin);
        let _ = fs::remove_file(&lock_path);
        let mkfifo_lock = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&lock_path)
            .status()
            .unwrap();
        assert!(mkfifo_lock.success(), "mkfifo for lock path failed");

        assert!(matches!(
            store.lock_origin(&origin).unwrap_err(),
            SessionStoreError::NotARegularFile { .. }
        ));
    }

    #[test]
    fn delete_if_matches_deletes_matching_session_and_reload_never_resurrects_it() {
        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("management"));
        let origin = origin("cloud.example.test");
        let original = make_session(&origin, "rw_tok_to_delete");

        assert_eq!(
            store
                .delete_if_matches(&origin, &original.access_token)
                .unwrap(),
            super::ConditionalDeleteOutcome::NotFound
        );

        store.save(&origin, &original).unwrap();
        assert_eq!(
            store
                .delete_if_matches(&origin, &original.access_token)
                .unwrap(),
            super::ConditionalDeleteOutcome::Deleted
        );
        assert!(store.load(&origin).unwrap().is_none());

        // Fresh store handle (simulating reload/restart) must never resurrect a deleted session.
        let reloaded_store = SessionStore::new(dir.path().join("management"));
        assert!(reloaded_store.load(&origin).unwrap().is_none());
    }

    #[test]
    fn delete_if_matches_preserves_newer_session_when_replaced_concurrently_under_lock() {
        let dir = tempdir().unwrap();
        let store = Arc::new(SessionStore::new(dir.path().join("management")));
        let origin = Arc::new(origin("cloud.example.test"));

        let old_session = make_session(&origin, "rw_tok_old_session");
        let new_session = make_session(&origin, "rw_tok_new_session");
        store.save(&origin, &old_session).unwrap();

        // Hold the origin lock to simulate a concurrent login committing while logout waits.
        let lock = store.lock_origin(&origin).unwrap();
        let store_for_logout = Arc::clone(&store);
        let origin_for_logout = Arc::clone(&origin);
        let old_token = old_session.access_token.clone();
        let logout_thread = thread::spawn(move || {
            store_for_logout.delete_if_matches(&origin_for_logout, &old_token)
        });

        // Commit the replacement session while holding the lock, then release the lock.
        let bytes = super::serialize_and_validate_session(&origin, &new_session).unwrap();
        store
            .commit_locked(&lock, &origin, bytes.as_slice(), || false)
            .unwrap();
        drop(lock);

        let outcome = logout_thread.join().unwrap().unwrap();
        assert_eq!(outcome, super::ConditionalDeleteOutcome::Replaced);

        let loaded = store
            .load(&origin)
            .unwrap()
            .expect("newer session must survive");
        assert_eq!(loaded.access_token.expose_secret(), "rw_tok_new_session");
    }
}
