//! How config, the command line and Control write a peer and what it offers: a canonical key or a
//! one-label alias, and a Service name. None of these is ever a DNS name.

use std::fmt;

use crate::{EndpointIdentity, ParseEndpointIdentityError};

/// The longest alias or Service name.
const MAX_NAME: usize = 63;

/// Starts every key, so no alias may start with it.
const KEY_PREFIX: &str = "rw1";

/// 1–63 lowercase ASCII letters, digits or interior hyphens.
pub(crate) fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=MAX_NAME).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// Whether `name` can stand for a key in `[peers]` or a Managed directory.
pub(crate) fn valid_alias(name: &str) -> bool {
    valid_name(name) && !looks_like_key(name)
}

/// Whether `text` can only mean a key, well formed or not. A hostname has a dot.
pub(crate) fn looks_like_key(text: &str) -> bool {
    !text.contains('.')
        && text
            .get(..KEY_PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(KEY_PREFIX))
}

/// A peer as a Forward or an inbound policy names it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum PeerName {
    Key(EndpointIdentity),
    Alias(String),
}

/// Why a text names no peer. It never carries the text.
#[derive(Debug)]
pub(crate) enum PeerNameError {
    Key(ParseEndpointIdentityError),
    Alias,
}

impl fmt::Display for PeerNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(error) => error.fmt(formatter),
            Self::Alias => formatter.write_str(
                "a peer is a full `rw1` key or an alias of 1-63 lowercase letters, digits or interior hyphens",
            ),
        }
    }
}

impl PeerName {
    /// Anything that starts like a key must be a whole one, so a damaged key never becomes an
    /// alias.
    pub(crate) fn parse(text: &str) -> Result<Self, PeerNameError> {
        if looks_like_key(text) {
            return text.parse().map(Self::Key).map_err(PeerNameError::Key);
        }
        match valid_name(text) {
            true => Ok(Self::Alias(text.to_owned())),
            false => Err(PeerNameError::Alias),
        }
    }
}

/// What a Forward or a one-shot call reaches, as written: `home/ssh`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TargetName {
    pub(crate) peer: PeerName,
    pub(crate) service: String,
}

impl TargetName {
    /// The error is the reason alone and never quotes `text`.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let (peer, service) = text
            .split_once('/')
            .filter(|(_, service)| !service.contains('/'))
            .ok_or_else(|| {
                "must be PEER/SERVICE with exactly one slash, such as home/ssh".to_owned()
            })?;
        let peer = PeerName::parse(peer).map_err(|error| error.to_string())?;
        if !valid_name(service) {
            return Err(INVALID_SERVICE_NAME.to_owned());
        }
        Ok(Self {
            peer,
            service: service.to_owned(),
        })
    }
}

pub(crate) const INVALID_SERVICE_NAME: &str =
    "a Service name is 1-63 lowercase ASCII letters, digits or interior hyphens";

#[cfg(test)]
mod tests {
    use super::{PeerName, TargetName};

    const KEY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

    #[test]
    fn a_target_is_one_peer_and_one_service() {
        assert_eq!(
            TargetName::parse("home/ssh"),
            Ok(TargetName {
                peer: PeerName::Alias("home".to_owned()),
                service: "ssh".to_owned(),
            })
        );
        assert_eq!(
            TargetName::parse(&format!("{KEY}/game-2")),
            Ok(TargetName {
                peer: PeerName::Key(KEY.parse().expect("key")),
                service: "game-2".to_owned(),
            })
        );
        // Service names have no reserved prefix.
        assert!(TargetName::parse("home/rw1").is_ok());
        assert!(TargetName::parse(&format!("{0}/{0}", "a".repeat(63))).is_ok());
    }

    #[test]
    fn damaged_targets_are_refused_without_quoting_them() {
        let one_letter_off = KEY.replace("ct38md", "ct38mq");
        for target in [
            "home",
            "/ssh",
            "home/",
            "home/ssh/",
            "home//ssh",
            "home.lan/ssh",
            "home/ssh.1",
            "*/ssh",
            "home/*",
            "Home/ssh",
            "home/SSH",
            "-home/ssh",
            "home/ssh-",
            " home/ssh",
            "rw1/ssh",
            "rw1home/ssh",
            &format!("{}/ssh", KEY.to_ascii_uppercase()),
            &format!("{}/ssh", &KEY[..60]),
            &format!("{KEY}q/ssh"),
            &format!("{one_letter_off}/ssh"),
            &format!("{}/ssh", "a".repeat(64)),
            &format!("home/{}", "a".repeat(64)),
        ] {
            let reason = TargetName::parse(target).expect_err(target);
            assert!(!reason.contains(&KEY[3..]), "{reason}");
        }
    }
}
