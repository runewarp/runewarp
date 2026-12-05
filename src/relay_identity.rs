use std::fmt;
use std::path::Path;
use std::str::FromStr;

use crate::identity::{
    IdentityKey, IdentityKeyFileError, IdentityTextError, IdentityTextErrorKind,
    parse_identity_text, spki_fingerprint, write_identity_text, write_identity_text_error,
};

/// Stable pinned-public-key Relay identity used to authenticate to Control.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RelayIdentity([u8; 32]);

impl RelayIdentity {
    pub fn from_subject_public_key_info(subject_public_key_info: &[u8]) -> Self {
        Self(spki_fingerprint(subject_public_key_info))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for RelayIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_identity_text(formatter, &self.0)
    }
}

impl FromStr for RelayIdentity {
    type Err = ParseRelayIdentityError;

    /// Parses only the canonical identity text form: `rwid_` and 64 lowercase hex characters.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_identity_text(value)
            .map(Self)
            .map_err(|error| match error {
                IdentityTextError::LegacyBareHex(bytes) => {
                    ParseRelayIdentityError::LegacyBareHex(Self(bytes))
                }
                IdentityTextError::MissingPrefix => ParseRelayIdentityError::MissingPrefix,
                IdentityTextError::WrongLength => ParseRelayIdentityError::WrongLength,
                IdentityTextError::InvalidHex => ParseRelayIdentityError::InvalidHex,
            })
    }
}

#[derive(Debug)]
pub enum ParseRelayIdentityError {
    /// The value is the removed bare hex form. Carries the identity so the error can show its
    /// canonical spelling.
    LegacyBareHex(RelayIdentity),
    MissingPrefix,
    WrongLength,
    InvalidHex,
}

impl fmt::Display for ParseRelayIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::LegacyBareHex(identity) => IdentityTextErrorKind::LegacyBareHex(identity),
            Self::MissingPrefix => IdentityTextErrorKind::MissingPrefix,
            Self::WrongLength => IdentityTextErrorKind::WrongLength,
            Self::InvalidHex => IdentityTextErrorKind::InvalidHex,
        };
        write_identity_text_error(formatter, "relay", kind)
    }
}

impl std::error::Error for ParseRelayIdentityError {}

/// Read the externally provisioned Relay identity key and derive its fingerprint.
pub fn read_relay_identity(path: &Path) -> Result<RelayIdentity, IdentityKeyFileError> {
    Ok(IdentityKey::read(path)?.relay_identity())
}

#[cfg(test)]
mod tests {
    use super::RelayIdentity;

    #[test]
    fn parses_canonical_relay_identities() {
        let identity = "rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            .parse::<RelayIdentity>()
            .unwrap();

        assert_eq!(
            identity.to_string(),
            "rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn rejects_non_canonical_relay_identities() {
        assert!(
            "rwid_00112233445566778899AAbbccddeeff00112233445566778899aabbccddeeff"
                .parse::<RelayIdentity>()
                .is_err()
        );
    }
}
