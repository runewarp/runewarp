//! Shared protected filesystem operations for owner-only management sessions and Endpoint
//! installation bindings.
//!
//! On Unix, every open uses `O_NOFOLLOW` descriptor-relative `openat`, checks `mode & 0o077 == 0`
//! on the opened descriptor (allowing read-only `0500`/`0400` credentials without a writable
//! sidecar), and serializes atomic writes under an exclusive advisory file lock (`flock`) with
//! unique `0600` temporary files, `sync_all`, `renameat`, and directory sync.

#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};

use super::device::SensitiveBytes;
use crate::private_permissions::{PRIVATE_DIRECTORY_MODE, PRIVATE_FILE_MODE};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(super) enum ProtectedFsError {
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
    TooLarge {
        path: PathBuf,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

pub(super) fn read_sensitive_bounded(
    mut file: File,
    path: &Path,
    limit: usize,
) -> Result<SensitiveBytes, ProtectedFsError> {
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
                    return Err(ProtectedFsError::TooLarge {
                        path: path.to_path_buf(),
                    });
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                chunk.fill(0);
                compiler_fence(Ordering::SeqCst);
                return Err(ProtectedFsError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
}

pub(super) fn read_bounded(
    mut file: File,
    path: &Path,
    limit: usize,
) -> Result<Vec<u8>, ProtectedFsError> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() > limit {
                    return Err(ProtectedFsError::TooLarge {
                        path: path.to_path_buf(),
                    });
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(ProtectedFsError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
}

#[cfg(unix)]
fn verify_dir_fd_permissions(path: &Path, dir_file: &File) -> Result<(), ProtectedFsError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = dir_file.metadata().map_err(|source| ProtectedFsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(ProtectedFsError::NotADirectory {
            path: path.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(ProtectedFsError::LoosePermissions {
            path: path.to_path_buf(),
            mode,
            expected_mode: PRIVATE_DIRECTORY_MODE,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn verify_file_fd_permissions(path: &Path, file: &File) -> Result<(), ProtectedFsError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = file.metadata().map_err(|source| ProtectedFsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(ProtectedFsError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(ProtectedFsError::LoosePermissions {
            path: path.to_path_buf(),
            mode,
            expected_mode: PRIVATE_FILE_MODE,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn classify_dir_open_error(dir: &Path, errno: rustix::io::Errno) -> ProtectedFsError {
    if errno == rustix::io::Errno::LOOP {
        return ProtectedFsError::SymlinkNotAllowed {
            path: dir.to_path_buf(),
        };
    }
    if errno == rustix::io::Errno::NOTDIR {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return ProtectedFsError::SymlinkNotAllowed {
                path: dir.to_path_buf(),
            };
        }
        return ProtectedFsError::NotADirectory {
            path: dir.to_path_buf(),
        };
    }
    ProtectedFsError::Io {
        path: dir.to_path_buf(),
        source: io::Error::from_raw_os_error(errno.raw_os_error()),
    }
}

#[cfg(unix)]
pub(super) fn open_existing_protected_directory_unix(
    dir: &Path,
) -> Result<Option<File>, ProtectedFsError> {
    use rustix::fs::{CWD, Mode, OFlags, openat};

    let (parent, child_name) = match (
        dir.parent().filter(|p| !p.as_os_str().is_empty()),
        dir.file_name(),
    ) {
        (Some(parent), Some(child)) => (parent, child),
        _ => {
            return match openat(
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
            };
        }
    };

    let parent_fd = match openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(errno) if errno == rustix::io::Errno::NOENT => return Ok(None),
        Err(errno) => return Err(classify_dir_open_error(parent, errno)),
    };

    match openat(
        &parent_fd,
        child_name,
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
pub(super) fn ensure_and_open_protected_directory_unix(
    dir: &Path,
) -> Result<File, ProtectedFsError> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, mkdirat, openat};

    if let Some(existing) = open_existing_protected_directory_unix(dir)? {
        return Ok(existing);
    }

    let (parent, child_name) = match (
        dir.parent().filter(|p| !p.as_os_str().is_empty()),
        dir.file_name(),
    ) {
        (Some(parent), Some(child)) => (parent, child),
        _ => {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = DirBuilder::new();
            builder.mode(PRIVATE_DIRECTORY_MODE);
            let created_by_us = match builder.create(dir) {
                Ok(()) => true,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => false,
                Err(source) => {
                    return Err(ProtectedFsError::Io {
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
                fchmod(&fd, Mode::from_raw_mode(PRIVATE_DIRECTORY_MODE as _)).map_err(|errno| {
                    ProtectedFsError::Io {
                        path: dir.to_path_buf(),
                        source: io::Error::from_raw_os_error(errno.raw_os_error()),
                    }
                })?;
            }
            let file = File::from(fd);
            verify_dir_fd_permissions(dir, &file)?;
            return Ok(file);
        }
    };

    if let Some(grandparent) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(grandparent).map_err(|source| ProtectedFsError::Io {
            path: grandparent.to_path_buf(),
            source,
        })?;
    }

    match DirBuilder::new().create(parent) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(ProtectedFsError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
    }

    // Open the application-owned parent directory with O_NOFOLLOW so a symlink at
    // `$XDG_STATE_HOME/runewarp` cannot redirect protected reads or writes.
    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| classify_dir_open_error(parent, errno))?;

    let created_by_us = match mkdirat(
        &parent_fd,
        child_name,
        Mode::from_raw_mode(PRIVATE_DIRECTORY_MODE as _),
    ) {
        Ok(()) => true,
        Err(errno) if errno == rustix::io::Errno::EXIST => false,
        Err(errno) => {
            return Err(ProtectedFsError::Io {
                path: dir.to_path_buf(),
                source: io::Error::from_raw_os_error(errno.raw_os_error()),
            });
        }
    };

    let fd = openat(
        &parent_fd,
        child_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| classify_dir_open_error(dir, errno))?;

    if created_by_us {
        // Set exact 0700 on the opened directory descriptor (never path-based) so umask never
        // alters a freshly created store directory.
        fchmod(&fd, Mode::from_raw_mode(PRIVATE_DIRECTORY_MODE as _)).map_err(|errno| {
            ProtectedFsError::Io {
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
pub(super) fn open_protected_lock_file_unix(
    dir_file: &File,
    lock_name: &str,
    lock_path: &Path,
) -> Result<File, ProtectedFsError> {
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
                    ProtectedFsError::Io {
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
                        return Err(ProtectedFsError::SymlinkNotAllowed {
                            path: lock_path.to_path_buf(),
                        });
                    }
                    Err(open_err) => {
                        return Err(ProtectedFsError::Io {
                            path: lock_path.to_path_buf(),
                            source: io::Error::from_raw_os_error(open_err.raw_os_error()),
                        });
                    }
                }
            }
            Err(errno) if errno == rustix::io::Errno::LOOP => {
                return Err(ProtectedFsError::SymlinkNotAllowed {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(errno) => {
                return Err(ProtectedFsError::Io {
                    path: lock_path.to_path_buf(),
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                });
            }
        }
    }

    Err(ProtectedFsError::Io {
        path: lock_path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to open protected lock file after concurrent creation",
        ),
    })
}

#[cfg(unix)]
pub(super) fn open_existing_protected_file_unix(
    dir_file: &File,
    filename: impl AsRef<std::ffi::OsStr>,
    path: &Path,
) -> Result<Option<File>, ProtectedFsError> {
    use rustix::fs::{Mode, OFlags, openat};

    match openat(
        dir_file,
        filename.as_ref(),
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
            Err(ProtectedFsError::SymlinkNotAllowed {
                path: path.to_path_buf(),
            })
        }
        Err(errno) => Err(ProtectedFsError::Io {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(errno.raw_os_error()),
        }),
    }
}

#[cfg(unix)]
pub(super) fn write_protected_file_atomically_unix(
    dir_file: &File,
    dir_path: &Path,
    target_name: &str,
    target_path: &Path,
    contents: &[u8],
    mut pre_commit_cancelled: impl FnMut() -> bool,
) -> Result<(), ProtectedFsError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, renameat, unlinkat};

    for _ in 0..16 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".{target_name}.runewarp-tmp-{}-{seq}", std::process::id());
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
                return Err(ProtectedFsError::Io {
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
            return Err(ProtectedFsError::Io {
                path: temp_path,
                source,
            });
        }

        if pre_commit_cancelled() {
            let _ = unlinkat(dir_file, &temp_name, AtFlags::empty());
            return Err(ProtectedFsError::Cancelled);
        }

        if let Err(errno) = renameat(dir_file, &temp_name, dir_file, target_name) {
            let _ = unlinkat(dir_file, &temp_name, AtFlags::empty());
            return Err(ProtectedFsError::Io {
                path: target_path.to_path_buf(),
                source: io::Error::from_raw_os_error(errno.raw_os_error()),
            });
        }

        let _ = dir_file.sync_all();
        return Ok(());
    }

    Err(ProtectedFsError::Io {
        path: target_path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate a unique temporary file for atomic replacement",
        ),
    })
}

#[cfg(not(unix))]
pub(super) fn ensure_protected_directory_non_unix(dir: &Path) -> Result<(), ProtectedFsError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => return verify_protected_directory_metadata_non_unix(dir, &metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ProtectedFsError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| ProtectedFsError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    match DirBuilder::new().create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(ProtectedFsError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    let metadata = fs::symlink_metadata(dir).map_err(|source| ProtectedFsError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    verify_protected_directory_metadata_non_unix(dir, &metadata)
}

#[cfg(not(unix))]
pub(super) fn verify_protected_directory_metadata_non_unix(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), ProtectedFsError> {
    if metadata.file_type().is_symlink() {
        return Err(ProtectedFsError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_dir() {
        return Err(ProtectedFsError::NotADirectory {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn check_existing_protected_file_non_unix(path: &Path) -> Result<(), ProtectedFsError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => verify_protected_file_metadata_non_unix(path, &metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ProtectedFsError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(not(unix))]
pub(super) fn verify_protected_file_metadata_non_unix(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), ProtectedFsError> {
    if metadata.file_type().is_symlink() {
        return Err(ProtectedFsError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_file() {
        return Err(ProtectedFsError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn open_protected_lock_file_non_unix(path: &Path) -> Result<File, ProtectedFsError> {
    for _ in 0..4 {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                verify_protected_file_metadata_non_unix(path, &metadata)?;
                return OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|source| ProtectedFsError::Io {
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
                        return Err(ProtectedFsError::Io {
                            path: path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(source) => {
                return Err(ProtectedFsError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Err(ProtectedFsError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to open protected lock file after concurrent creation",
        ),
    })
}

#[cfg(not(unix))]
pub(super) fn write_protected_file_atomically_non_unix(
    dir: &Path,
    dest: &Path,
    contents: &[u8],
    mut pre_commit_cancelled: impl FnMut() -> bool,
) -> Result<(), ProtectedFsError> {
    let filename = dest
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_owned());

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
                return Err(ProtectedFsError::Io {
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
            return Err(ProtectedFsError::Io {
                path: temp_path,
                source,
            });
        }

        if pre_commit_cancelled() {
            let _ = fs::remove_file(&temp_path);
            return Err(ProtectedFsError::Cancelled);
        }

        if let Err(source) = fs::rename(&temp_path, dest) {
            let _ = fs::remove_file(&temp_path);
            return Err(ProtectedFsError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }

        return Ok(());
    }

    Err(ProtectedFsError::Io {
        path: dest.to_path_buf(),
        source: io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate a unique temporary file for atomic replacement",
        ),
    })
}
