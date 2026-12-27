//! Protected per-user Endpoint installation binding storage.
//!
//! Persists only verified installation metadata (management origin, issuer, paired Control
//! address, installation ID, and full `rw1...` Endpoint identity fingerprint) separately from
//! human management sessions (`XDG_STATE_HOME/runewarp/management/`) and identity keys
//! (`XDG_DATA_HOME/runewarp/identity.key`).
//!
//! Reads open the directory and binding file read-only without creating a lock file, so read-only
//! owner-protected credentials (`0500` directory, `0400` file) work without a writable sidecar.
//! Writes serialize under an exclusive advisory file lock, reject stale replacements, and replace
//! atomically via a unique `0600` temporary file, `sync_all`, and `renameat`.

use std::fmt;
#[cfg(unix)]
use std::fs::File;
#[cfg(not(unix))]
use std::fs::{self, File};
use std::future::Future;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::time::Duration;

use futures_util::FutureExt as _;
use serde::{Deserialize, Serialize};

use super::client::MAX_MANAGEMENT_RESPONSE_BYTES;
use super::enrollment::{VerifiedEnrollmentResult, is_clean_id};
use super::origin::ManagementOrigin;
use super::protected_fs::{ProtectedFsError, read_bounded};
#[cfg(not(unix))]
use super::protected_fs::{
    check_existing_protected_file_non_unix, ensure_protected_directory_non_unix,
    open_protected_lock_file_non_unix, verify_protected_directory_metadata_non_unix,
    verify_protected_file_metadata_non_unix, write_protected_file_atomically_non_unix,
};
#[cfg(unix)]
use super::protected_fs::{
    ensure_and_open_protected_directory_unix, open_existing_protected_directory_unix,
    open_existing_protected_file_unix, open_protected_lock_file_unix,
    write_protected_file_atomically_unix,
};
use crate::paths::{XdgPathError, default_installation_binding_dir};
use crate::{ControlAddress, EndpointIdentity};

/// On-disk schema version for stored Endpoint installation bindings.
pub const INSTALLATION_SCHEMA_VERSION: u32 = 1;

/// Filename of the persisted installation binding inside the installation store directory.
pub const INSTALLATION_BINDING_FILENAME: &str = "binding.json";

/// Filename of the advisory write lock inside the installation store directory.
pub const INSTALLATION_LOCK_FILENAME: &str = "binding.lock";

/// Maximum serialized installation binding size (64 KiB), enforced on both save and load.
pub const MAX_INSTALLATION_FILE_BYTES: usize = MAX_MANAGEMENT_RESPONSE_BYTES;

/// Verified Endpoint installation metadata persisted separately from human sessions and keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationBinding {
    pub version: u32,
    pub origin: String,
    pub issuer: String,
    pub control: ControlAddress,
    pub installation_id: String,
    pub endpoint_identity: EndpointIdentity,
}

impl InstallationBinding {
    /// Builds and validates an [`InstallationBinding`] from a [`VerifiedEnrollmentResult`].
    pub fn from_verified(
        verified: &VerifiedEnrollmentResult,
    ) -> Result<Self, InstallationStoreError> {
        let origin = ManagementOrigin::parse(&verified.origin).map_err(|_| {
            InstallationStoreError::InvalidBinding {
                path: PathBuf::from(INSTALLATION_BINDING_FILENAME),
                reason: "invalid management origin in verified enrollment",
            }
        })?;
        let control = ControlAddress::parse(&verified.control).map_err(|_| {
            InstallationStoreError::InvalidBinding {
                path: PathBuf::from(INSTALLATION_BINDING_FILENAME),
                reason: "invalid Control address in verified enrollment",
            }
        })?;
        let endpoint_identity =
            EndpointIdentity::from_str(&verified.endpoint_identity).map_err(|_| {
                InstallationStoreError::InvalidBinding {
                    path: PathBuf::from(INSTALLATION_BINDING_FILENAME),
                    reason: "invalid Endpoint identity fingerprint in verified enrollment",
                }
            })?;
        let binding = Self {
            version: INSTALLATION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: verified.issuer.clone(),
            control,
            installation_id: verified.installation_id.clone(),
            endpoint_identity,
        };
        validate_binding(&binding, Path::new(INSTALLATION_BINDING_FILENAME))?;
        Ok(binding)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInstallationBinding {
    version: u32,
    origin: String,
    issuer: String,
    control: String,
    installation_id: String,
    endpoint_identity: String,
}

/// Exclusive advisory file lock guard held while writing or replacing an installation binding.
#[derive(Debug)]
pub struct InstallationLockGuard {
    _file: File,
    #[cfg(unix)]
    dir_file: File,
}

/// Protected Endpoint installation binding store.
///
/// Keeps verified installation metadata in an owner-only directory (`0700` directory, `0600` files
/// on Unix), supports reading from read-only owner-only locations (`0500` directory, `0400` file)
/// without creating a lock file, refuses symlinks and loose permissions without auto-chmod, and
/// serializes atomic writes under an exclusive advisory lock with compare-and-swap stale
/// replacement refusal.
#[derive(Clone, Debug)]
pub struct InstallationStore {
    root: PathBuf,
}

impl InstallationStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn open_default() -> Result<Self, InstallationStoreError> {
        let root =
            default_installation_binding_dir().map_err(InstallationStoreError::ResolvePath)?;
        Ok(Self::new(root))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn binding_path(&self) -> PathBuf {
        self.root.join(INSTALLATION_BINDING_FILENAME)
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join(INSTALLATION_LOCK_FILENAME)
    }

    /// Acquires an exclusive advisory lock for writes, ensuring the store directory and lock file
    /// exist with owner-only permissions and no symlinks.
    pub fn lock(&self) -> Result<InstallationLockGuard, InstallationStoreError> {
        let lock_path = self.lock_path();
        #[cfg(unix)]
        {
            let dir_file = ensure_and_open_protected_directory_unix(&self.root)?;
            let file =
                open_protected_lock_file_unix(&dir_file, INSTALLATION_LOCK_FILENAME, &lock_path)?;
            file.lock().map_err(|source| InstallationStoreError::Io {
                path: lock_path,
                source,
            })?;
            Ok(InstallationLockGuard {
                _file: file,
                dir_file,
            })
        }
        #[cfg(not(unix))]
        {
            ensure_protected_directory_non_unix(&self.root)?;
            let file = open_protected_lock_file_non_unix(&lock_path)?;
            file.lock().map_err(|source| InstallationStoreError::Io {
                path: lock_path,
                source,
            })?;
            Ok(InstallationLockGuard { _file: file })
        }
    }

    /// Attempts to acquire the exclusive write lock without blocking.
    pub fn try_lock(&self) -> Result<Option<InstallationLockGuard>, InstallationStoreError> {
        let lock_path = self.lock_path();
        #[cfg(unix)]
        {
            let dir_file = ensure_and_open_protected_directory_unix(&self.root)?;
            let file =
                open_protected_lock_file_unix(&dir_file, INSTALLATION_LOCK_FILENAME, &lock_path)?;
            match file.try_lock() {
                Ok(()) => Ok(Some(InstallationLockGuard {
                    _file: file,
                    dir_file,
                })),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(source)) => Err(InstallationStoreError::Io {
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
                Ok(()) => Ok(Some(InstallationLockGuard { _file: file })),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(source)) => Err(InstallationStoreError::Io {
                    path: lock_path,
                    source,
                }),
            }
        }
    }

    /// Loads the stored installation binding if present, without creating the store directory or
    /// any lock file. Refuses symlinks, non-regular files, and loose permissions.
    pub fn load(&self) -> Result<Option<InstallationBinding>, InstallationStoreError> {
        let path = self.binding_path();

        #[cfg(unix)]
        let file = {
            let Some(dir_file) = open_existing_protected_directory_unix(&self.root)? else {
                return Ok(None);
            };
            let Some(file) =
                open_existing_protected_file_unix(&dir_file, INSTALLATION_BINDING_FILENAME, &path)?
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
                    return Err(InstallationStoreError::Io {
                        path: self.root.clone(),
                        source,
                    });
                }
            }
            match fs::symlink_metadata(&path) {
                Ok(metadata) => verify_protected_file_metadata_non_unix(&path, &metadata)?,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(source) => return Err(InstallationStoreError::Io { path, source }),
            }
            File::open(&path).map_err(|source| InstallationStoreError::Io {
                path: path.clone(),
                source,
            })?
        };

        load_binding_from_file(file, &path).map(Some)
    }

    /// Loads an explicit installation binding file read-only without creating any directory or
    /// lock file. Fails closed if the file or its parent directory is missing, symlinked,
    /// non-regular, or has group/other permissions (`mode & 0o077 != 0`).
    pub fn load_file(path: &Path) -> Result<InstallationBinding, InstallationStoreError> {
        let Some(file_name) = path.file_name() else {
            return Err(InstallationStoreError::NotARegularFile {
                path: path.to_path_buf(),
            });
        };
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        #[cfg(unix)]
        let file = {
            let Some(dir_file) = open_existing_protected_directory_unix(parent_dir)? else {
                return Err(InstallationStoreError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::new(
                        ErrorKind::NotFound,
                        "installation binding directory does not exist",
                    ),
                });
            };
            let Some(file) = open_existing_protected_file_unix(&dir_file, file_name, path)? else {
                return Err(InstallationStoreError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::new(
                        ErrorKind::NotFound,
                        "installation binding file does not exist",
                    ),
                });
            };
            file
        };

        #[cfg(not(unix))]
        let file = {
            let _ = file_name;
            let dir_meta =
                fs::symlink_metadata(parent_dir).map_err(|source| InstallationStoreError::Io {
                    path: parent_dir.to_path_buf(),
                    source,
                })?;
            verify_protected_directory_metadata_non_unix(parent_dir, &dir_meta)?;
            let file_meta =
                fs::symlink_metadata(path).map_err(|source| InstallationStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            verify_protected_file_metadata_non_unix(path, &file_meta)?;
            File::open(path).map_err(|source| InstallationStoreError::Io {
                path: path.to_path_buf(),
                source,
            })?
        };

        load_binding_from_file(file, path)
    }

    /// Atomically saves `binding` under an exclusive lock ONLY if the on-disk binding still equals
    /// `expected_prior`.
    ///
    /// Refuses stale replacements (including concurrent enrollment races where another process
    /// wrote a binding after `expected_prior` was observed).
    pub fn save_if_unchanged(
        &self,
        expected_prior: Option<&InstallationBinding>,
        binding: &InstallationBinding,
    ) -> Result<PathBuf, InstallationStoreError> {
        let bytes = serialize_and_validate_binding(binding, &self.binding_path())?;
        let lock = self.lock()?;
        self.commit_locked(&lock, expected_prior, &bytes, || false)
    }

    /// Atomically saves `binding` under an exclusive lock ONLY if the on-disk binding still equals
    /// `expected_prior`, keeping `cancel` active during lock acquisition and immediately before
    /// committing the atomic rename.
    pub async fn save_if_unchanged_with_cancel<CancelFut>(
        &self,
        expected_prior: Option<&InstallationBinding>,
        binding: &InstallationBinding,
        cancel: CancelFut,
    ) -> Result<PathBuf, InstallationStoreError>
    where
        CancelFut: Future<Output = ()>,
    {
        let bytes = serialize_and_validate_binding(binding, &self.binding_path())?;
        let mut cancel = Box::pin(cancel);

        let lock = loop {
            if cancel.as_mut().now_or_never().is_some() {
                return Err(InstallationStoreError::Cancelled);
            }
            if let Some(guard) = self.try_lock()? {
                break guard;
            }
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(InstallationStoreError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        };

        self.commit_locked(&lock, expected_prior, &bytes, || {
            cancel.as_mut().now_or_never().is_some()
        })
    }

    fn commit_locked(
        &self,
        lock: &InstallationLockGuard,
        expected_prior: Option<&InstallationBinding>,
        contents: &[u8],
        pre_commit_cancelled: impl FnMut() -> bool,
    ) -> Result<PathBuf, InstallationStoreError> {
        let path = self.binding_path();

        #[cfg(unix)]
        {
            let current = open_existing_protected_file_unix(
                &lock.dir_file,
                INSTALLATION_BINDING_FILENAME,
                &path,
            )?
            .map(|file| load_binding_from_file(file, &path))
            .transpose()?;

            if current.as_ref() != expected_prior {
                return Err(InstallationStoreError::StaleReplacement { path });
            }

            write_protected_file_atomically_unix(
                &lock.dir_file,
                &self.root,
                INSTALLATION_BINDING_FILENAME,
                &path,
                contents,
                pre_commit_cancelled,
            )?;
        }

        #[cfg(not(unix))]
        {
            let _ = lock;
            check_existing_protected_file_non_unix(&path)?;
            let current = match File::open(&path) {
                Ok(file) => Some(load_binding_from_file(file, &path)?),
                Err(error) if error.kind() == ErrorKind::NotFound => None,
                Err(source) => {
                    return Err(InstallationStoreError::Io {
                        path: path.clone(),
                        source,
                    });
                }
            };
            if current.as_ref() != expected_prior {
                return Err(InstallationStoreError::StaleReplacement { path });
            }
            write_protected_file_atomically_non_unix(
                &self.root,
                &path,
                contents,
                pre_commit_cancelled,
            )?;
        }

        Ok(path)
    }
}

fn load_binding_from_file(
    file: File,
    path: &Path,
) -> Result<InstallationBinding, InstallationStoreError> {
    let bytes = read_bounded(file, path, MAX_INSTALLATION_FILE_BYTES)?;
    let raw: RawInstallationBinding =
        serde_json::from_slice(&bytes).map_err(|_| InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "invalid installation binding JSON",
        })?;

    if raw.version != INSTALLATION_SCHEMA_VERSION {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "unsupported installation binding schema version",
        });
    }

    let control = ControlAddress::parse(&raw.control).map_err(|_| {
        InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "invalid stored Control address",
        }
    })?;
    let endpoint_identity = EndpointIdentity::from_str(&raw.endpoint_identity).map_err(|_| {
        InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "invalid stored Endpoint identity fingerprint",
        }
    })?;

    let binding = InstallationBinding {
        version: raw.version,
        origin: raw.origin,
        issuer: raw.issuer,
        control,
        installation_id: raw.installation_id,
        endpoint_identity,
    };
    validate_binding(&binding, path)?;
    Ok(binding)
}

fn serialize_and_validate_binding(
    binding: &InstallationBinding,
    path: &Path,
) -> Result<Vec<u8>, InstallationStoreError> {
    validate_binding(binding, path)?;

    let raw = RawInstallationBinding {
        version: binding.version,
        origin: binding.origin.clone(),
        issuer: binding.issuer.clone(),
        control: binding.control.to_string(),
        installation_id: binding.installation_id.clone(),
        endpoint_identity: binding.endpoint_identity.to_string(),
    };
    let bytes = serde_json::to_vec(&raw).map_err(|_| InstallationStoreError::SerializeBinding)?;
    if bytes.len() > MAX_INSTALLATION_FILE_BYTES {
        return Err(InstallationStoreError::BindingTooLarge {
            limit: MAX_INSTALLATION_FILE_BYTES,
        });
    }
    Ok(bytes)
}

fn validate_binding(
    binding: &InstallationBinding,
    path: &Path,
) -> Result<(), InstallationStoreError> {
    if binding.version != INSTALLATION_SCHEMA_VERSION {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "unsupported installation binding schema version",
        });
    }
    let parsed_origin = ManagementOrigin::parse(&binding.origin).map_err(|_| {
        InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "invalid management origin",
        }
    })?;
    if binding.origin != parsed_origin.authority() {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "non-canonical management origin",
        });
    }
    if binding.issuer != parsed_origin.https_origin() {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "issuer does not match management origin",
        });
    }
    if &binding.control != parsed_origin.expected_control_address() {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "Control address does not match paired management origin",
        });
    }
    if !is_clean_id(&binding.installation_id) {
        return Err(InstallationStoreError::InvalidBinding {
            path: path.to_path_buf(),
            reason: "invalid installation_id",
        });
    }
    Ok(())
}

/// Errors returned by [`InstallationStore`].
#[derive(Debug)]
pub enum InstallationStoreError {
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
    BindingTooLarge {
        limit: usize,
    },
    SerializeBinding,
    InvalidBinding {
        path: PathBuf,
        reason: &'static str,
    },
    StaleReplacement {
        path: PathBuf,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

impl From<ProtectedFsError> for InstallationStoreError {
    fn from(error: ProtectedFsError) -> Self {
        match error {
            ProtectedFsError::Cancelled => Self::Cancelled,
            ProtectedFsError::SymlinkNotAllowed { path } => Self::SymlinkNotAllowed { path },
            ProtectedFsError::NotADirectory { path } => Self::NotADirectory { path },
            ProtectedFsError::NotARegularFile { path } => Self::NotARegularFile { path },
            ProtectedFsError::LoosePermissions {
                path,
                mode,
                expected_mode,
            } => Self::LoosePermissions {
                path,
                mode,
                expected_mode,
            },
            ProtectedFsError::TooLarge { path } => Self::InvalidBinding {
                path,
                reason: "installation binding file exceeds maximum size",
            },
            ProtectedFsError::Io { path, source } => Self::Io { path, source },
        }
    }
}

impl fmt::Display for InstallationStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResolvePath(error) => write!(formatter, "{error}"),
            Self::Cancelled => formatter.write_str("installation binding save cancelled"),
            Self::SymlinkNotAllowed { path } => write!(
                formatter,
                "refusing symlink at protected installation binding path {}",
                path.display()
            ),
            Self::NotADirectory { path } => write!(
                formatter,
                "protected installation binding directory {} is not a directory",
                path.display()
            ),
            Self::NotARegularFile { path } => write!(
                formatter,
                "protected installation binding path {} is not a regular file",
                path.display()
            ),
            Self::LoosePermissions {
                path,
                mode,
                expected_mode,
            } => write!(
                formatter,
                "refusing installation binding path {} because group or others have access (mode {mode:04o}); restrict it with `chmod {expected_mode:o}`",
                path.display()
            ),
            Self::BindingTooLarge { limit } => write!(
                formatter,
                "installation binding exceeds the {limit}-byte storage limit"
            ),
            Self::SerializeBinding => {
                formatter.write_str("failed to serialize installation binding")
            }
            Self::InvalidBinding { path, reason } => write!(
                formatter,
                "stored installation binding {} is invalid: {reason}",
                path.display()
            ),
            Self::StaleReplacement { path } => write!(
                formatter,
                "refusing stale installation binding replacement at {}: the binding changed concurrently",
                path.display()
            ),
            Self::Io { path, source } => write!(
                formatter,
                "installation binding storage error at {}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for InstallationStoreError {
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

    use super::*;
    use crate::cloud::{EnrollmentOwner, VerifiedEnrollmentResult};
    use crate::generate_endpoint_identity;

    fn sample_verified(
        origin: &str,
        installation_id: &str,
        identity: &EndpointIdentity,
    ) -> VerifiedEnrollmentResult {
        let parsed = ManagementOrigin::parse(origin).expect("valid origin");
        VerifiedEnrollmentResult {
            origin: parsed.authority(),
            issuer: parsed.https_origin(),
            control: parsed.expected_control_address().to_string(),
            enrollment_id: "enr_1".to_owned(),
            installation_id: installation_id.to_owned(),
            installation_name: "prod-host".to_owned(),
            endpoint_identity: identity.to_string(),
            comparison_fingerprint: identity.comparison_fingerprint(),
            owner: EnrollmentOwner {
                account_id: "acc_1".to_owned(),
                account_name: Some("Acme".to_owned()),
                user_id: "usr_1".to_owned(),
                user_email: Some("ops@example.test".to_owned()),
                user_name: Some("Ops".to_owned()),
            },
            enrolled_at: Some("2026-12-27T00:00:00Z".to_owned()),
            initial_caller_grants: Vec::new(),
        }
    }

    #[test]
    fn save_and_load_round_trip_with_owner_only_permissions() {
        let dir = tempdir().unwrap();
        let store = InstallationStore::new(dir.path().join("installation"));
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test:8443",
            "inst_abc123",
            &key.endpoint_identity,
        ))
        .unwrap();

        assert_eq!(store.load().unwrap(), None);

        let saved_path = store.save_if_unchanged(None, &binding).unwrap();
        assert_eq!(saved_path, store.binding_path());

        let loaded = store.load().unwrap().expect("binding present");
        assert_eq!(loaded, binding);

        // Verify persisted JSON contains only the verified installation metadata (no owner PII,
        // no bearer token, no enrollment handle).
        let raw_text = fs::read_to_string(&saved_path).unwrap();
        let json: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 6);
        assert_eq!(obj["version"], 1);
        assert_eq!(obj["origin"], "cloud.example.test:8443");
        assert_eq!(obj["issuer"], "https://cloud.example.test:8443");
        assert_eq!(obj["control"], "control.example.test:8443");
        assert_eq!(obj["installation_id"], "inst_abc123");
        assert_eq!(obj["endpoint_identity"], key.endpoint_identity.to_string());

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(store.root()).unwrap().permissions().mode() & 0o7777;
            let file_mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o7777;
            let lock_mode = fs::metadata(store.lock_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
            assert_eq!(lock_mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_succeeds_from_read_only_directory_without_creating_lock_file() {
        let dir = tempdir().unwrap();
        let ro_root = dir.path().join("ro-installation");
        let store = InstallationStore::new(ro_root.clone());
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_ro",
            &key.endpoint_identity,
        ))
        .unwrap();

        store.save_if_unchanged(None, &binding).unwrap();
        // Remove lock file and make both the binding file (0400) and directory (0500) read-only,
        // simulating a read-only systemd credential directory with no writable sidecar.
        fs::remove_file(store.lock_path()).unwrap();
        fs::set_permissions(store.binding_path(), fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o500)).unwrap();

        let loaded = store.load().unwrap().expect("read-only binding loads");
        assert_eq!(loaded, binding);
        assert!(
            !store.lock_path().exists(),
            "read-only load must not create a lock sidecar"
        );

        // Restore writable mode so tempdir cleanup succeeds.
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(store.binding_path(), fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn refuses_stale_replacement_when_binding_changed_concurrently() {
        let dir = tempdir().unwrap();
        let store = InstallationStore::new(dir.path().join("installation"));
        let key_a = generate_endpoint_identity().unwrap();
        let key_b = generate_endpoint_identity().unwrap();
        let binding_a = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_a",
            &key_a.endpoint_identity,
        ))
        .unwrap();
        let binding_b = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_b",
            &key_b.endpoint_identity,
        ))
        .unwrap();

        store.save_if_unchanged(None, &binding_a).unwrap();

        // A stale caller that expected None must be refused without overwriting binding_a.
        let err = store.save_if_unchanged(None, &binding_b).unwrap_err();
        assert!(matches!(
            err,
            InstallationStoreError::StaleReplacement { .. }
        ));
        assert_eq!(store.load().unwrap(), Some(binding_a));
    }

    #[test]
    fn concurrent_initial_saves_allow_exactly_one_winner() {
        let dir = tempdir().unwrap();
        let store = Arc::new(InstallationStore::new(dir.path().join("installation")));
        let key_a = generate_endpoint_identity().unwrap();
        let key_b = generate_endpoint_identity().unwrap();
        let binding_a = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_a",
            &key_a.endpoint_identity,
        ))
        .unwrap();
        let binding_b = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_b",
            &key_b.endpoint_identity,
        ))
        .unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let store_a = Arc::clone(&store);
        let barrier_a = Arc::clone(&barrier);
        let a_clone = binding_a.clone();
        let handle_a = thread::spawn(move || {
            barrier_a.wait();
            store_a.save_if_unchanged(None, &a_clone)
        });

        let store_b = Arc::clone(&store);
        let barrier_b = Arc::clone(&barrier);
        let b_clone = binding_b.clone();
        let handle_b = thread::spawn(move || {
            barrier_b.wait();
            store_b.save_if_unchanged(None, &b_clone)
        });

        let res_a = handle_a.join().unwrap();
        let res_b = handle_b.join().unwrap();
        match (res_a, res_b) {
            (Ok(_), Err(InstallationStoreError::StaleReplacement { .. })) => {
                assert_eq!(store.load().unwrap(), Some(binding_a));
            }
            (Err(InstallationStoreError::StaleReplacement { .. }), Ok(_)) => {
                assert_eq!(store.load().unwrap(), Some(binding_b));
            }
            (other_a, other_b) => {
                panic!(
                    "expected exactly one winner and one StaleReplacement, got ({other_a:?}, {other_b:?})"
                )
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_and_loose_permissions_without_auto_chmod() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_1",
            &key.endpoint_identity,
        ))
        .unwrap();

        // 1. Symlink at store directory.
        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let link_dir = dir.path().join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();
        let symlink_store = InstallationStore::new(link_dir);
        assert!(matches!(
            symlink_store.load().unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
        assert!(matches!(
            symlink_store.save_if_unchanged(None, &binding).unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));

        // 2. Symlink at binding.json.
        let store = InstallationStore::new(dir.path().join("inst"));
        fs::create_dir(store.root()).unwrap();
        fs::set_permissions(store.root(), fs::Permissions::from_mode(0o700)).unwrap();
        let target = dir.path().join("target.json");
        fs::write(&target, "{}").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, store.binding_path()).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
        assert!(matches!(
            store.save_if_unchanged(None, &binding).unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
        fs::remove_file(store.binding_path()).unwrap();

        // 3. Loose permissions on binding.json (0644) — refused, never auto-chmodded.
        store.save_if_unchanged(None, &binding).unwrap();
        fs::set_permissions(store.binding_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::LoosePermissions { mode: 0o644, .. }
        ));
        assert_eq!(
            fs::metadata(store.binding_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644,
            "store must never auto-chmod loose files"
        );

        // 4. Loose permissions on store directory (0755).
        fs::set_permissions(store.binding_path(), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(store.root(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::LoosePermissions { mode: 0o755, .. }
        ));

        // 5. FIFO at binding.json — refused immediately without blocking.
        fs::set_permissions(store.root(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(store.binding_path()).unwrap();
        let fifo_path = store.binding_path();
        let mkfifo_status = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(mkfifo_status.success(), "mkfifo failed");
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::NotARegularFile { .. }
        ));
        assert!(matches!(
            store.save_if_unchanged(None, &binding).unwrap_err(),
            InstallationStoreError::NotARegularFile { .. }
        ));
    }

    #[test]
    fn rejects_corrupt_or_mismatched_binding_json() {
        let dir = tempdir().unwrap();
        let store = InstallationStore::new(dir.path().join("installation"));
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_1",
            &key.endpoint_identity,
        ))
        .unwrap();
        store.save_if_unchanged(None, &binding).unwrap();

        // Unknown field rejected.
        fs::write(
            store.binding_path(),
            format!(
                r#"{{"version":1,"origin":"cloud.example.test","issuer":"https://cloud.example.test","control":"control.example.test","installation_id":"inst_1","endpoint_identity":"{}","access_token":"secret"}}"#,
                key.endpoint_identity
            ),
        )
        .unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::InvalidBinding { .. }
        ));

        // Mismatched Control address rejected.
        fs::write(
            store.binding_path(),
            format!(
                r#"{{"version":1,"origin":"cloud.example.test","issuer":"https://cloud.example.test","control":"control.other.test","installation_id":"inst_1","endpoint_identity":"{}"}}"#,
                key.endpoint_identity
            ),
        )
        .unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::InvalidBinding { .. }
        ));
    }

    #[test]
    fn accepts_clean_unicode_installation_id_matching_enrollment_validator() {
        let dir = tempdir().unwrap();
        let store = InstallationStore::new(dir.path().join("installation"));
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_é_α",
            &key.endpoint_identity,
        ))
        .unwrap();

        store.save_if_unchanged(None, &binding).unwrap();
        assert_eq!(store.load().unwrap(), Some(binding));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_runewarp_parent_directory_on_load_and_save() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let real_parent = dir.path().join("real-runewarp");
        fs::create_dir(&real_parent).unwrap();
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
        let real_inst = real_parent.join("installation");
        fs::create_dir(&real_inst).unwrap();
        fs::set_permissions(&real_inst, fs::Permissions::from_mode(0o700)).unwrap();

        let link_parent = dir.path().join("runewarp");
        symlink(&real_parent, &link_parent).unwrap();

        let store = InstallationStore::new(link_parent.join("installation"));
        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test",
            "inst_parent_link",
            &key.endpoint_identity,
        ))
        .unwrap();

        assert!(matches!(
            store.load().unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
        assert!(matches!(
            store.save_if_unchanged(None, &binding).unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_file_reads_readonly_credential_and_fails_closed_on_missing_or_unsafe_paths() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let cred_dir = dir.path().join("runewarp-endpoint.service");
        fs::create_dir(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let key = generate_endpoint_identity().unwrap();
        let binding = InstallationBinding::from_verified(&sample_verified(
            "cloud.example.test:8443",
            "inst_cred_01",
            &key.endpoint_identity,
        ))
        .unwrap();

        let source_store = InstallationStore::new(dir.path().join("staging"));
        source_store.save_if_unchanged(None, &binding).unwrap();

        let cred_file = cred_dir.join("custom-binding.json");
        fs::copy(source_store.binding_path(), &cred_file).unwrap();
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let loaded = InstallationStore::load_file(&cred_file).unwrap();
        assert_eq!(loaded, binding);
        assert!(!cred_dir.join(INSTALLATION_LOCK_FILENAME).exists());

        // Missing explicit file fails closed.
        let missing = cred_dir.join("missing.json");
        assert!(matches!(
            InstallationStore::load_file(&missing).unwrap_err(),
            InstallationStoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound
        ));

        // Loose file permissions (0444) are refused without auto-chmod.
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(matches!(
            InstallationStore::load_file(&cred_file).unwrap_err(),
            InstallationStoreError::LoosePermissions { .. }
        ));
        assert_eq!(
            fs::metadata(&cred_file).unwrap().permissions().mode() & 0o777,
            0o444
        );
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o400)).unwrap();

        // Symlinked file is refused.
        let link_file = cred_dir.join("link.json");
        symlink(&cred_file, &link_file).unwrap();
        assert!(matches!(
            InstallationStore::load_file(&link_file).unwrap_err(),
            InstallationStoreError::SymlinkNotAllowed { .. }
        ));
    }
}
