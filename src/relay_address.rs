use std::fmt;

use crate::{RelayHostname, RelayHostnameError};

pub(crate) const DEFAULT_RELAY_PORT: u16 = 443;

/// Production Relay-address ceiling shared by static Endpoint config and Managed assignments.
pub(crate) const MAX_ENDPOINT_RELAY_ADDRESSES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayAddress {
    hostname: RelayHostname,
    port: u16,
}

impl RelayAddress {
    pub fn parse(value: &str) -> Result<Self, RelayAddressError> {
        let (raw_hostname, port) = match value.rsplit_once(':') {
            Some((hostname, raw_port)) => {
                let port = raw_port
                    .parse::<u16>()
                    .map_err(|_| RelayAddressError::InvalidPort)?;
                (hostname, port)
            }
            None => (value, DEFAULT_RELAY_PORT),
        };

        if raw_hostname.is_empty() {
            return Err(RelayAddressError::MissingHostname);
        }

        let hostname =
            RelayHostname::try_from(raw_hostname).map_err(RelayAddressError::InvalidHostname)?;
        Ok(Self { hostname, port })
    }

    pub fn hostname(&self) -> &RelayHostname {
        &self.hostname
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayAddressError {
    MissingHostname,
    InvalidPort,
    InvalidHostname(RelayHostnameError),
}

impl fmt::Display for RelayAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHostname => formatter.write_str("hostname must not be empty"),
            Self::InvalidPort => formatter.write_str("port must be a valid u16"),
            Self::InvalidHostname(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RelayAddressError {}
