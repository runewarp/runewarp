use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Exclusive per-origin advisory file lock guard held while reading, writing, or deleting a
/// stored session.
#[derive(Debug)]
pub struct SessionLockGuard {
    _file: File,
}

/// Protected per-user, per-origin management session store.
///
/// Keeps human management sessions in a dedicated owner-only directory (`0700` directory, `0600`
/// files on Unix), refuses symlinks and loose permissions without auto-chmod, and serializes
/// replacement under an exclusive advisory file lock with atomic write + sync + rename.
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

    /// Deterministic per-origin session file path inside the store directory.
    ///
    /// DNS hostnames never contain `_`, so `<host>_<port>.json` is injective and portable.
    pub fn session_path(&self, origin: &ManagementOrigin) -> PathBuf {
        self.root
            .join(format!("{}_{}.json", origin.host(), origin.port()))
    }

    /// Deterministic per-origin advisory lock file path inside the store directory.
    pub fn lock_path(&self, origin: &ManagementOrigin) -> PathBuf {
        self.root
            .join(format!("{}_{}.lock", origin.host(), origin.port()))
    }

    /// Acquires an exclusive advisory lock for `origin`, ensuring the store directory and lock
    /// file exist with owner-only permissions and no symlinks.
    pub fn lock_origin(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<SessionLockGuard, SessionStoreError> {
        ensure_protected_directory(&self.root)?;
        let lock_path = self.lock_path(origin);
        let file = open_protected_lock_file(&lock_path)?;
        file.lock().map_err(|source| SessionStoreError::Io {
            path: lock_path,
            source,
        })?;
        Ok(SessionLockGuard { _file: file })
    }

    /// Atomically saves or replaces the stored session for `origin` under an exclusive lock.
    pub fn save(
        &self,
        origin: &ManagementOrigin,
        session: &StoredSession,
    ) -> Result<PathBuf, SessionStoreError> {
        validate_session_binding(origin, session)?;
        let _lock = self.lock_origin(origin)?;

        let path = self.session_path(origin);
        check_existing_protected_file(&path)?;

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
        let bytes = SensitiveBytes::from_vec(
            serde_json::to_vec(&raw).map_err(|_| SessionStoreError::SerializeSession)?,
        );

        write_protected_file_atomically(&self.root, &path, bytes.as_slice())?;
        Ok(path)
    }

    /// Loads the stored session for `origin` if present, refusing symlinks and loose permissions.
    pub fn load(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<Option<StoredSession>, SessionStoreError> {
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) => verify_protected_directory_metadata(&self.root, &metadata)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(SessionStoreError::Io {
                    path: self.root.clone(),
                    source,
                });
            }
        }

        let path = self.session_path(origin);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => verify_protected_file_metadata(&path, &metadata)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(SessionStoreError::Io { path, source }),
        }

        let file = File::open(&path).map_err(|source| SessionStoreError::Io {
            path: path.clone(),
            source,
        })?;
        // Re-check file metadata after open to catch swaps or loose permissions.
        let opened_meta = file.metadata().map_err(|source| SessionStoreError::Io {
            path: path.clone(),
            source,
        })?;
        verify_protected_file_metadata(&path, &opened_meta)?;

        let mut buf = Vec::new();
        let limit = (MAX_MANAGEMENT_RESPONSE_BYTES as u64).saturating_add(1);
        file.take(limit)
            .read_to_end(&mut buf)
            .map_err(|source| SessionStoreError::Io {
                path: path.clone(),
                source,
            })?;
        let bytes = SensitiveBytes::from_vec(buf);
        if bytes.len() > MAX_MANAGEMENT_RESPONSE_BYTES {
            return Err(SessionStoreError::InvalidSession {
                path,
                reason: "session file exceeds maximum size",
            });
        }

        let raw: RawStoredSession = serde_json::from_slice(bytes.as_slice()).map_err(|_| {
            SessionStoreError::InvalidSession {
                path: path.clone(),
                reason: "invalid session JSON",
            }
        })?;

        if raw.version != SESSION_SCHEMA_VERSION {
            return Err(SessionStoreError::InvalidSession {
                path,
                reason: "unsupported session schema version",
            });
        }

        let control =
            ControlAddress::parse(&raw.control).map_err(|_| SessionStoreError::InvalidSession {
                path: path.clone(),
                reason: "invalid stored Control address",
            })?;
        let access_token =
            AccessToken::new(raw.access_token.expose_secret().to_owned()).map_err(|_| {
                SessionStoreError::InvalidSession {
                    path: path.clone(),
                    reason: "invalid stored access_token",
                }
            })?;

        let session = StoredSession {
            version: raw.version,
            origin: raw.origin,
            issuer: raw.issuer,
            control,
            access_token,
            scope: raw.scope,
            session_id: raw.session_id,
            user_id: raw.user_id,
            account_id: raw.account_id,
            created_at: raw.created_at,
        };
        validate_session_binding(origin, &session).map_err(|_| {
            SessionStoreError::InvalidSession {
                path,
                reason: "stored session does not match requested management origin",
            }
        })?;

        Ok(Some(session))
    }

    /// Deletes the stored session for `origin` under an exclusive lock. Returns `true` if a
    /// session file existed and was removed.
    pub fn delete(&self, origin: &ManagementOrigin) -> Result<bool, SessionStoreError> {
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) => verify_protected_directory_metadata(&self.root, &metadata)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(SessionStoreError::Io {
                    path: self.root.clone(),
                    source,
                });
            }
        }

        let _lock = self.lock_origin(origin)?;
        let path = self.session_path(origin);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => verify_protected_file_metadata(&path, &metadata)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(source) => return Err(SessionStoreError::Io { path, source }),
        }

        fs::remove_file(&path).map_err(|source| SessionStoreError::Io { path, source })?;
        Ok(true)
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

fn ensure_protected_directory(dir: &Path) -> Result<(), SessionStoreError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => return verify_protected_directory_metadata(dir, &metadata),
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

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(PRIVATE_DIRECTORY_MODE);
    }

    match builder.create(dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Override any restrictive umask on the newly created directory.
                fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))
                    .map_err(|source| SessionStoreError::Io {
                        path: dir.to_path_buf(),
                        source,
                    })?;
            }
        }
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
    verify_protected_directory_metadata(dir, &metadata)
}

fn verify_protected_directory_metadata(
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(SessionStoreError::LoosePermissions {
                path: path.to_path_buf(),
                mode,
                expected_mode: PRIVATE_DIRECTORY_MODE,
            });
        }
    }
    Ok(())
}

fn check_existing_protected_file(path: &Path) -> Result<(), SessionStoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => verify_protected_file_metadata(path, &metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(SessionStoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn verify_protected_file_metadata(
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(SessionStoreError::LoosePermissions {
                path: path.to_path_buf(),
                mode,
                expected_mode: PRIVATE_FILE_MODE,
            });
        }
    }
    Ok(())
}

fn open_protected_lock_file(path: &Path) -> Result<File, SessionStoreError> {
    for _ in 0..4 {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                verify_protected_file_metadata(path, &metadata)?;
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|source| SessionStoreError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                let post_meta =
                    fs::symlink_metadata(path).map_err(|source| SessionStoreError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                verify_protected_file_metadata(path, &post_meta)?;
                let fd_meta = file.metadata().map_err(|source| SessionStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
                verify_protected_file_metadata(path, &fd_meta)?;
                return Ok(file);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let mut options = OpenOptions::new();
                options.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(PRIVATE_FILE_MODE);
                }
                match options.open(path) {
                    Ok(file) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
                                .map_err(|source| SessionStoreError::Io {
                                    path: path.to_path_buf(),
                                    source,
                                })?;
                        }
                        return Ok(file);
                    }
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

fn write_protected_file_atomically(
    dir: &Path,
    dest: &Path,
    contents: &[u8],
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
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(PRIVATE_FILE_MODE);
        }

        let mut file = match options.open(&temp_path) {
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
            }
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

        if let Err(source) = fs::rename(&temp_path, dest) {
            let _ = fs::remove_file(&temp_path);
            return Err(SessionStoreError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }

        #[cfg(unix)]
        {
            if let Ok(dir_handle) = File::open(dir) {
                let _ = dir_handle.sync_all();
            }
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

    use super::{SESSION_SCHEMA_VERSION, SessionStore, SessionStoreError, StoredSession};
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

        // 1. Directory symlink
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

        // 2. Session file symlink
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
        assert_eq!(fs::read(&decoy).unwrap(), b"decoy");

        // 3. Lock file symlink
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
}
