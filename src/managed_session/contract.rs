//! The Managed contract marker: Control and Core each send it exactly once on the events
//! exchange, before either side admits the session or acts on its data.

use http::{HeaderMap, HeaderName, HeaderValue};

/// Carried by the events request and by its success response. State requests stay unmarked: the
/// session ID already ties them to the admitted downlink.
pub(super) const CONTRACT_HEADER: HeaderName = HeaderName::from_static("runewarp-contract");

pub(super) const CONTRACT: HeaderValue = HeaderValue::from_static("1");

/// Whether `headers` carry the marker exactly once, with exactly this contract.
pub(super) fn accepts(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTRACT_HEADER).iter();
    values.next() == Some(&CONTRACT) && values.next().is_none()
}

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
pub(crate) mod tests;
