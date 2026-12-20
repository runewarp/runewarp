//! The Managed contract marker: Control and Core each send it exactly once on the events
//! exchange, before either side admits the session or acts on its data.

use std::fmt;

use http::{HeaderMap, HeaderName, HeaderValue};

/// Carried by the events request and by its success response. State requests stay unmarked: the
/// session ID already ties them to the admitted downlink.
pub(super) const CONTRACT_HEADER: HeaderName = HeaderName::from_static("runewarp-contract");

pub(super) const CONTRACT: HeaderValue = HeaderValue::from_static("2");

/// Carried on Relay events requests (`/v1/relay/events`) to bind the running Relay instance's
/// runtime generation before Control admits the session or sends any authorization snapshot.
pub(super) const RELAY_GENERATION_HEADER: HeaderName =
    HeaderName::from_static("runewarp-relay-generation");

/// Carried on Endpoint events requests (`/v1/endpoint/events`) to declare whether the session
/// is a hosting daemon (`hosting`) or an independent caller (`caller`).
pub(super) const ENDPOINT_ROLE_HEADER: HeaderName =
    HeaderName::from_static("runewarp-endpoint-role");

/// Why a successful SSE response failed contract-marker validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContractMarkerError {
    Missing,
    Duplicate,
    Incompatible,
}

impl fmt::Display for ContractMarkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("missing header"),
            Self::Duplicate => formatter.write_str("duplicate header"),
            Self::Incompatible => formatter.write_str("mismatched value"),
        }
    }
}

/// Validate that `headers` carry the marker exactly once, with exactly this contract.
pub(super) fn validate(headers: &HeaderMap) -> Result<(), ContractMarkerError> {
    let mut values = headers.get_all(CONTRACT_HEADER).iter();
    let Some(first) = values.next() else {
        return Err(ContractMarkerError::Missing);
    };
    if values.next().is_some() {
        return Err(ContractMarkerError::Duplicate);
    }
    if first != CONTRACT {
        return Err(ContractMarkerError::Incompatible);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
pub(crate) mod tests;
