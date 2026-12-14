//! The two QUIC keys a Relay instance keeps across restarts.
//!
//! An Endpoint holds its Tunnel connection open until it hears otherwise, and a killed Relay says
//! nothing. The restarted Relay answers packets for connections it no longer knows with a
//! stateless reset. That works only when it still has both keys: the CID key, to recognize its
//! earlier connection IDs, and the reset key, to prove to the Endpoint that the reset is genuine.

use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::hmac;
use rand::RngCore;

use crate::cert_file_ops;
use crate::private_permissions::{PRIVATE_DIRECTORY_MODE, PRIVATE_FILE_MODE};

/// File name of the keys in the Runewarp data directory.
pub(crate) const RELAY_TRANSPORT_KEY_FILENAME: &str = "relay-transport.key";

/// Marks the file and its layout version. The layout is this marker, the reset key and the CID
/// key, with nothing between or after them.
const MARKER: &[u8; 16] = b"runewarp-rtk-v1\n";
const RESET_KEY_LEN: usize = 32;
const CID_KEY_LEN: usize = 16;

/// One Relay instance's stateless-reset key and connection ID key.
///
/// Never share them between Relay instances: an instance would then hand out valid resets for the
/// connections of another.
pub struct RelayTransportKeys {
    reset_key: [u8; RESET_KEY_LEN],
    cid_key: [u8; CID_KEY_LEN],
}

impl RelayTransportKeys {
    /// New random keys, which last only as long as this value.
    pub fn generate() -> Self {
        let mut keys = Self {
            reset_key: [0; RESET_KEY_LEN],
            cid_key: [0; CID_KEY_LEN],
        };
        let mut rng = rand::rng();
        rng.fill_bytes(&mut keys.reset_key);
        rng.fill_bytes(&mut keys.cid_key);
        keys
    }

    /// The keys saved at `path`, or new ones saved there when nothing exists at `path`.
    ///
    /// A file that cannot be read, parsed or created is an error. It is never replaced, and the
    /// caller never gets keys that a restart would lose.
    pub fn load_or_create(path: &Path) -> Result<Self, RelayTransportKeyError> {
        match fs::read(path) {
            Ok(contents) => {
                Self::parse(&contents).ok_or_else(|| RelayTransportKeyError::Malformed {
                    path: path.to_path_buf(),
                })
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let keys = Self::generate();
                keys.create(path)
                    .map_err(|source| RelayTransportKeyError::Create {
                        path: path.to_path_buf(),
                        source,
                    })?;
                Ok(keys)
            }
            Err(source) => Err(RelayTransportKeyError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    fn parse(contents: &[u8]) -> Option<Self> {
        let (reset_key, cid_key) = contents
            .strip_prefix(MARKER)?
            .split_at_checked(RESET_KEY_LEN)?;
        Some(Self {
            reset_key: reset_key.try_into().ok()?,
            cid_key: cid_key.try_into().ok()?,
        })
    }

    /// Renames a complete file into place, so a failed write leaves no malformed file behind.
    fn create(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            cert_file_ops::create_directory(parent, PRIVATE_DIRECTORY_MODE)?;
        }
        let contents = [&MARKER[..], &self.reset_key, &self.cid_key].concat();
        cert_file_ops::replace_file_atomically_with_mode(path, &contents, PRIVATE_FILE_MODE)
    }

    /// QUIC endpoint configuration for the Tunnel listener bound to `listener`.
    ///
    /// Each listener gets its own reset key. With one key for all of them, anyone who saw a
    /// connection ID on one listener could send it to another, which does not know the connection,
    /// and get back the token that closes it (RFC 9000, section 21.11).
    pub(crate) fn endpoint_config(&self, listener: SocketAddr) -> quinn::EndpointConfig {
        let reset_key = derive(&self.reset_key, &format!("tunnel listener {listener}"));
        let mut config = quinn::EndpointConfig::new(Arc::new(hmac::Key::new(
            hmac::HMAC_SHA256,
            reset_key.as_ref(),
        )));
        let cid_key = self.quinn_cid_key();
        config.cid_generator(move || {
            Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(cid_key))
        });
        config
    }

    /// The 64-bit key that Quinn's connection ID generator takes, derived from the CID key.
    ///
    /// Quinn's generator is a fast hash, not a cryptographic one, so its connection IDs may reveal
    /// this value. Deriving it one way keeps the CID key itself secret.
    fn quinn_cid_key(&self) -> u64 {
        let derived = derive(&self.cid_key, "quinn hashed connection id generator");
        let mut key = [0; 8];
        key.copy_from_slice(&derived.as_ref()[..8]);
        u64::from_le_bytes(key)
    }
}

/// HMAC-SHA256 of `purpose` under `key`.
fn derive(key: &[u8], purpose: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), purpose.as_bytes())
}

/// Why a Relay's transport keys could not be loaded or saved.
#[derive(Debug)]
pub enum RelayTransportKeyError {
    Read { path: PathBuf, source: io::Error },
    Create { path: PathBuf, source: io::Error },
    Malformed { path: PathBuf },
}

impl fmt::Display for RelayTransportKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(
                formatter,
                "failed to read the Relay transport key file {}: {source}",
                path.display()
            ),
            Self::Create { path, source } => write!(
                formatter,
                "failed to create the Relay transport key file {}: {source}",
                path.display()
            ),
            Self::Malformed { path } => write!(
                formatter,
                "{} is not a Relay transport key file this version can read; remove it to create a new one",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RelayTransportKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::Create { source, .. } => Some(source),
            Self::Malformed { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::time::Duration;

    use quinn::ConnectionIdGenerator;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::{RelayTransportKeyError, RelayTransportKeys};

    fn error(path: &Path) -> RelayTransportKeyError {
        match RelayTransportKeys::load_or_create(path) {
            Ok(_) => panic!("{} loaded", path.display()),
            Err(error) => error,
        }
    }

    #[test]
    fn a_missing_file_is_created_and_later_starts_reuse_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("runewarp/relay-transport.key");

        let created = RelayTransportKeys::load_or_create(&path).unwrap();
        let contents = fs::read(&path).unwrap();
        let reloaded = RelayTransportKeys::load_or_create(&path).unwrap();

        assert_eq!(reloaded.reset_key, created.reset_key);
        assert_eq!(reloaded.cid_key, created.cid_key);
        assert_eq!(fs::read(&path).unwrap(), contents);

        let other =
            RelayTransportKeys::load_or_create(&directory.path().join("other.key")).unwrap();
        assert_ne!(other.reset_key, created.reset_key);
        assert_ne!(other.cid_key, created.cid_key);
    }

    #[test]
    fn the_file_layout_is_a_marker_then_the_reset_key_then_the_cid_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("relay-transport.key");
        let mut contents = b"runewarp-rtk-v1\n".to_vec();
        contents.extend([0x11; 32]);
        contents.extend([0x22; 16]);
        fs::write(&path, &contents).unwrap();

        let keys = RelayTransportKeys::load_or_create(&path).unwrap();

        assert_eq!(keys.reset_key, [0x11; 32]);
        assert_eq!(keys.cid_key, [0x22; 16]);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_and_its_directory_are_private_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;

        crate::private_permissions::test_support::run_under_umasks(
            "relay_transport_keys::tests::the_file_and_its_directory_are_private_whatever_the_umask",
            || {
                let directory = tempfile::tempdir().unwrap();
                let parent = directory.path().join("runewarp");
                let path = parent.join("relay-transport.key");
                RelayTransportKeys::load_or_create(&path).unwrap();

                let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode(&path), 0o600);
                assert_eq!(mode(&parent), 0o700);
            },
        );
    }

    #[test]
    fn a_malformed_file_is_an_error_and_stays_as_it_was() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("relay-transport.key");
        RelayTransportKeys::load_or_create(&path).unwrap();
        let valid = fs::read(&path).unwrap();
        let mut other_version = valid.clone();
        other_version[14] = b'2';

        for malformed in [
            Vec::new(),
            valid[..valid.len() - 1].to_vec(),
            [valid.as_slice(), b"\n"].concat(),
            other_version,
        ] {
            fs::write(&path, &malformed).unwrap();
            let error = error(&path);
            assert!(
                matches!(error, RelayTransportKeyError::Malformed { .. }),
                "{error}"
            );
            assert!(
                error.to_string().contains(&path.display().to_string()),
                "{error}"
            );
            assert_eq!(fs::read(&path).unwrap(), malformed);
        }
    }

    #[test]
    fn an_unreadable_file_is_an_error_naming_the_path() {
        let directory = tempfile::tempdir().unwrap();
        // A directory is unreadable as a file for every user, root included.
        let path = directory.path().join("relay-transport.key");
        fs::create_dir(&path).unwrap();

        let error = error(&path);

        assert!(matches!(error, RelayTransportKeyError::Read { .. }));
        assert!(
            error.to_string().contains(&path.display().to_string()),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_created_is_an_error_naming_the_path() {
        let directory = tempfile::tempdir().unwrap();
        // A dangling link reads as missing, but no directory can be created in its place.
        let parent = directory.path().join("runewarp");
        std::os::unix::fs::symlink(directory.path().join("gone"), &parent).unwrap();
        let path = parent.join("relay-transport.key");

        let error = error(&path);

        assert!(
            matches!(error, RelayTransportKeyError::Create { .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains(&path.display().to_string()),
            "{error}"
        );
    }

    /// The token in the stateless reset that a Tunnel listener at `listener` sends for `cid`.
    async fn reset_token(
        keys: &RelayTransportKeys,
        listener: &str,
        cid: &quinn::ConnectionId,
    ) -> Vec<u8> {
        let endpoint = quinn::Endpoint::new(
            keys.endpoint_config(listener.parse().unwrap()),
            None,
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        // A short-header packet: the fixed bit, the connection ID, then opaque bytes.
        let packet = [&[0x40_u8][..], &cid[..], &[0; 100]].concat();
        socket
            .send_to(&packet, endpoint.local_addr().unwrap())
            .await
            .unwrap();
        let mut reset = [0; 1500];
        let length = timeout(Duration::from_secs(10), socket.recv(&mut reset))
            .await
            .expect("a known connection ID gets a stateless reset")
            .unwrap();
        reset[length - 16..length].to_vec()
    }

    #[tokio::test]
    async fn a_listener_resets_its_own_connections_after_a_restart_and_no_other_listeners() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("relay-transport.key");
        let keys = RelayTransportKeys::load_or_create(&path).unwrap();
        let cid =
            quinn_proto::HashedConnectionIdGenerator::from_key(keys.quinn_cid_key()).generate_cid();
        let token = reset_token(&keys, "0.0.0.0:443", &cid).await;

        let restarted = RelayTransportKeys::load_or_create(&path).unwrap();

        assert_eq!(reset_token(&restarted, "0.0.0.0:443", &cid).await, token);
        // Otherwise anyone who saw a connection ID could ask the other listener for the token that
        // closes the connection.
        assert_ne!(reset_token(&restarted, "[::]:443", &cid).await, token);
    }
}
