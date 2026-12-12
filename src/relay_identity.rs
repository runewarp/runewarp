use std::fmt;
use std::path::Path;
use std::str::FromStr;

use crate::identity::{
    IdentityKey, IdentityKeyFileError, IdentityTextError, parse_identity_text, spki_fingerprint,
    write_identity_text, write_identity_text_error,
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

    /// Parses only the canonical identity text form: `rw1` and 58 lowercase Bech32m characters.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_identity_text(value)
            .map(Self)
            .map_err(ParseRelayIdentityError::from)
    }
}

/// Why a value is not the canonical `rw1` identity text form.
#[derive(Debug)]
pub enum ParseRelayIdentityError {
    MissingPrefix,
    WrongLength,
    InvalidCharacter,
    BadChecksum,
    NonZeroPadding,
}

impl From<IdentityTextError> for ParseRelayIdentityError {
    fn from(error: IdentityTextError) -> Self {
        match error {
            IdentityTextError::MissingPrefix => Self::MissingPrefix,
            IdentityTextError::WrongLength => Self::WrongLength,
            IdentityTextError::InvalidCharacter => Self::InvalidCharacter,
            IdentityTextError::BadChecksum => Self::BadChecksum,
            IdentityTextError::NonZeroPadding => Self::NonZeroPadding,
        }
    }
}

impl fmt::Display for ParseRelayIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = match self {
            Self::MissingPrefix => IdentityTextError::MissingPrefix,
            Self::WrongLength => IdentityTextError::WrongLength,
            Self::InvalidCharacter => IdentityTextError::InvalidCharacter,
            Self::BadChecksum => IdentityTextError::BadChecksum,
            Self::NonZeroPadding => IdentityTextError::NonZeroPadding,
        };
        write_identity_text_error(formatter, "relay", error)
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
        let identity = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"
            .parse::<RelayIdentity>()
            .unwrap();

        assert_eq!(
            identity.to_string(),
            "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"
        );
    }

    #[test]
    fn rejects_non_canonical_relay_identities() {
        assert!(
            "RW1QQGJYV6Y24N80ZYE42AUEH0WLUQPZG3NG32KVAUGNX4THNXAAMLSCT38MD"
                .parse::<RelayIdentity>()
                .is_err()
        );
    }
}
