use std::fmt;
use std::path::Path;
use std::str::FromStr;

use crate::identity::{
    HexFingerprintError, IdentityKey, IdentityKeyFileError, parse_lowercase_hex_fingerprint,
    spki_fingerprint, write_lowercase_hex,
};

/// Stable pinned-public-key Server identity used to authenticate to Control.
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
        write_lowercase_hex(formatter, &self.0)
    }
}

impl FromStr for RelayIdentity {
    type Err = ParseRelayIdentityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_lowercase_hex_fingerprint(value)
            .map(Self)
            .map_err(|error| match error {
                HexFingerprintError::WrongLength => ParseRelayIdentityError::WrongLength,
                HexFingerprintError::InvalidHex => ParseRelayIdentityError::InvalidHex,
            })
    }
}

#[derive(Debug)]
pub enum ParseRelayIdentityError {
    WrongLength,
    InvalidHex,
}

impl fmt::Display for ParseRelayIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength => write!(
                formatter,
                "server identity must be 64 lowercase hex characters"
            ),
            Self::InvalidHex => write!(
                formatter,
                "server identity must use lowercase hex without separators"
            ),
        }
    }
}

impl std::error::Error for ParseRelayIdentityError {}

/// Read the externally provisioned Server identity key and derive its fingerprint.
pub fn read_relay_identity(path: &Path) -> Result<RelayIdentity, IdentityKeyFileError> {
    Ok(IdentityKey::read(path)?.relay_identity())
}

#[cfg(test)]
mod tests {
    use super::RelayIdentity;

    #[test]
    fn parses_lowercase_hex_relay_identities() {
        let identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            .parse::<RelayIdentity>()
            .unwrap();

        assert_eq!(
            identity.to_string(),
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn rejects_non_lowercase_hex_relay_identities() {
        assert!(
            "00112233445566778899AAbbccddeeff00112233445566778899aabbccddeeff"
                .parse::<RelayIdentity>()
                .is_err()
        );
    }
}
