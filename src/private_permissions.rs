//! One permission rule for private keys and ACME state, the same in both roles.
//!
//! Runewarp writes these paths owner-only and warns when group or others have any access.
//! It never refuses to start over a loose mode and never changes the mode of an existing
//! path: Kubernetes Secret mounts default to `0644`, and `fsGroup` volumes are group-writable.

use std::fs;
use std::path::Path;

/// Mode for directories Runewarp creates for private state.
pub(crate) const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
/// Mode for private files Runewarp writes.
pub(crate) const PRIVATE_FILE_MODE: u32 = 0o600;

/// A path whose contents must stay private to its owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrivatePath {
    AcmeStateDirectory,
    AcmeCacheFile,
    IdentityKey,
    TlsPrivateKey,
}

impl PrivatePath {
    fn label(self) -> &'static str {
        match self {
            Self::AcmeStateDirectory => "ACME state directory",
            Self::AcmeCacheFile => "ACME cache file",
            Self::IdentityKey => "identity key",
            Self::TlsPrivateKey => "TLS private key",
        }
    }

    fn private_mode(self) -> u32 {
        match self {
            Self::AcmeStateDirectory => PRIVATE_DIRECTORY_MODE,
            Self::AcmeCacheFile | Self::IdentityKey | Self::TlsPrivateKey => PRIVATE_FILE_MODE,
        }
    }
}

/// Log one warning when group or others have any access to `path`.
///
/// Missing or unreadable metadata logs nothing: loading the path reports that failure.
pub(crate) fn warn_if_loose(role: &str, kind: PrivatePath, path: &Path) {
    if let Ok(metadata) = fs::metadata(path) {
        warn_if_mode_is_loose(role, kind, path, &metadata);
    }
}

/// Log one warning for the ACME state directory and for each directory and regular file
/// beneath it that group or others can access.
///
/// The state directory itself is followed when it is a symlink, so the mode of its target is
/// checked. Symlinks beneath it are not followed. The walk is best effort: an unreadable entry
/// logs nothing.
pub(crate) fn warn_about_loose_acme_state(role: &str, state_directory: &Path) {
    if let Ok(metadata) = fs::metadata(state_directory)
        && metadata.is_dir()
    {
        warn_about_loose_directory_tree(role, state_directory, &metadata);
    }
}

fn warn_about_loose_directory_tree(role: &str, directory: &Path, metadata: &fs::Metadata) {
    warn_if_mode_is_loose(role, PrivatePath::AcmeStateDirectory, directory, metadata);
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<_> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_dir() {
            warn_about_loose_directory_tree(role, &path, &metadata);
        } else if metadata.is_file() {
            warn_if_mode_is_loose(role, PrivatePath::AcmeCacheFile, &path, &metadata);
        }
    }
}

#[cfg(unix)]
fn warn_if_mode_is_loose(role: &str, kind: PrivatePath, path: &Path, metadata: &fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        crate::runtime_log::warning(
            role,
            &format!(
                "{} {} is accessible by group or others (mode {mode:04o}); restrict it with `chmod {:o}`",
                kind.label(),
                path.display(),
                kind.private_mode()
            ),
        );
    }
}

#[cfg(not(unix))]
fn warn_if_mode_is_loose(_role: &str, _kind: PrivatePath, _path: &Path, _metadata: &fs::Metadata) {}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::writer::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(SharedBuffer);

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .expect("buffer mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }

    fn subscriber(buffer: &SharedBuffer) -> impl tracing::Subscriber + Send + Sync + use<> {
        tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false),
        )
    }

    fn warnings(buffer: &SharedBuffer) -> Vec<String> {
        let bytes = buffer.0.lock().expect("buffer mutex poisoned").clone();
        String::from_utf8(bytes)
            .expect("log output must be valid UTF-8")
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("WARN "))
            .map(str::to_owned)
            .collect()
    }

    /// The `WARN` lines that `action` logs on this thread, without level or timestamp.
    pub(crate) fn captured_warnings<T>(action: impl FnOnce() -> T) -> (T, Vec<String>) {
        let buffer = SharedBuffer::default();
        let result = tracing::subscriber::with_default(subscriber(&buffer), action);
        (result, warnings(&buffer))
    }

    /// The `WARN` lines that `future` logs while it is polled, without spawned tasks.
    pub(crate) async fn captured_warnings_async<F: std::future::Future>(
        future: F,
    ) -> (F::Output, Vec<String>) {
        use tracing::instrument::WithSubscriber;

        let buffer = SharedBuffer::default();
        let result = future.with_subscriber(subscriber(&buffer)).await;
        (result, warnings(&buffer))
    }

    const UMASK_CHILD: &str = "RUNEWARP_TEST_UMASK_CHILD";

    /// Run the test `test_path` (its full path inside this test binary) again under umask
    /// `022` and then `000`. The outer run spawns the children; each child runs `body`.
    #[cfg(unix)]
    pub(crate) fn run_under_umasks(test_path: &str, body: impl FnOnce()) {
        if std::env::var_os(UMASK_CHILD).is_some() {
            body();
            return;
        }
        let executable = std::env::current_exe().expect("test executable path");
        for umask in ["022", "000"] {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "umask {umask} && exec \"$0\" --exact {test_path} --test-threads=1"
                ))
                .arg(&executable)
                .env(UMASK_CHILD, umask)
                .output()
                .expect("spawn umask child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "umask {umask} run failed:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::test_support::captured_warnings;
    use super::{PrivatePath, warn_about_loose_acme_state, warn_if_loose};

    fn set_mode(path: &std::path::Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &std::path::Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn any_group_or_other_bit_makes_a_private_key_loose() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("relay.key");
        fs::write(&path, b"key").unwrap();

        for private in [0o600, 0o400] {
            set_mode(&path, private);
            let ((), warnings) =
                captured_warnings(|| warn_if_loose("relay", PrivatePath::TlsPrivateKey, &path));
            assert!(warnings.is_empty(), "{private:o}: {warnings:?}");
        }
        for loose in [0o640, 0o604, 0o620, 0o602, 0o610, 0o601] {
            set_mode(&path, loose);
            let ((), warnings) =
                captured_warnings(|| warn_if_loose("relay", PrivatePath::TlsPrivateKey, &path));
            assert_eq!(
                warnings,
                [format!(
                    "relay warning: TLS private key {} is accessible by group or others (mode 0{loose:o}); restrict it with `chmod 600`",
                    path.display()
                )]
            );
            assert_eq!(mode(&path), loose, "the mode must not be changed");
        }
    }

    #[test]
    fn identity_keys_and_tls_private_keys_share_one_wording() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.key");
        fs::write(&path, b"key").unwrap();
        set_mode(&path, 0o644);

        let ((), warnings) = captured_warnings(|| {
            warn_if_loose("endpoint", PrivatePath::IdentityKey, &path);
            warn_if_loose("endpoint", PrivatePath::TlsPrivateKey, &path);
        });

        let display = path.display();
        assert_eq!(
            warnings,
            [
                format!(
                    "endpoint warning: identity key {display} is accessible by group or others (mode 0644); restrict it with `chmod 600`"
                ),
                format!(
                    "endpoint warning: TLS private key {display} is accessible by group or others (mode 0644); restrict it with `chmod 600`"
                ),
            ]
        );
    }

    #[test]
    fn a_missing_key_logs_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let ((), warnings) = captured_warnings(|| {
            warn_if_loose(
                "relay",
                PrivatePath::IdentityKey,
                &directory.path().join("missing.key"),
            );
        });
        assert!(warnings.is_empty());
    }

    #[test]
    fn loose_acme_state_warns_once_per_path_and_changes_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("acme");
        let committed = state.join("committed");
        fs::create_dir_all(&committed).unwrap();
        let private_file = state.join("cached_account_private");
        let loose_file = state.join("cached_cert_loose");
        let nested_file = committed.join("current.json");
        for file in [&private_file, &loose_file, &nested_file] {
            fs::write(file, b"state").unwrap();
            set_mode(file, 0o600);
        }
        set_mode(&loose_file, 0o644);
        set_mode(&nested_file, 0o660);
        set_mode(&committed, 0o700);
        set_mode(&state, 0o2770);
        std::os::unix::fs::symlink("/etc/hosts", state.join("ignored-link")).unwrap();

        let ((), warnings) = captured_warnings(|| warn_about_loose_acme_state("relay", &state));

        assert_eq!(
            warnings,
            [
                format!(
                    "relay warning: ACME state directory {} is accessible by group or others (mode 2770); restrict it with `chmod 700`",
                    state.display()
                ),
                format!(
                    "relay warning: ACME cache file {} is accessible by group or others (mode 0644); restrict it with `chmod 600`",
                    loose_file.display()
                ),
                format!(
                    "relay warning: ACME cache file {} is accessible by group or others (mode 0660); restrict it with `chmod 600`",
                    nested_file.display()
                ),
            ]
        );
        assert_eq!(mode(&state), 0o2770);
        assert_eq!(mode(&loose_file), 0o644);
        assert_eq!(mode(&nested_file), 0o660);
    }

    #[test]
    fn a_loose_nested_directory_warns() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("acme");
        let generations = state.join("committed/generations");
        fs::create_dir_all(&generations).unwrap();
        for path in [&state, &state.join("committed")] {
            set_mode(path, 0o700);
        }
        set_mode(&generations, 0o755);

        let ((), warnings) = captured_warnings(|| warn_about_loose_acme_state("endpoint", &state));

        assert_eq!(
            warnings,
            [format!(
                "endpoint warning: ACME state directory {} is accessible by group or others (mode 0755); restrict it with `chmod 700`",
                generations.display()
            )]
        );
    }

    #[test]
    fn a_symlinked_state_directory_is_checked_through_its_link() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        fs::create_dir(&target).unwrap();
        set_mode(&target, 0o755);
        let link = directory.path().join("acme");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let ((), warnings) = captured_warnings(|| warn_about_loose_acme_state("endpoint", &link));

        assert_eq!(
            warnings,
            [format!(
                "endpoint warning: ACME state directory {} is accessible by group or others (mode 0755); restrict it with `chmod 700`",
                link.display()
            )]
        );
    }
}
