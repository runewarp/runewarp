use std::fmt;

use serde::Deserialize;
use url::{Host, Url};

use super::origin::ManagementOrigin;
use crate::ControlAddress;

/// Verified RFC 8414 OAuth authorization server metadata bound to one [`ManagementOrigin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMetadata {
    pub issuer: String,
    pub device_authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub runewarp_control: ControlAddress,
}

#[derive(Deserialize)]
struct RawAuthorizationServerMetadata {
    issuer: String,
    device_authorization_endpoint: String,
    token_endpoint: String,
    runewarp_control: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataValidationError {
    InvalidJson(String),
    IssuerMismatch {
        expected: String,
    },
    InvalidUrl {
        field: &'static str,
        reason: &'static str,
    },
    InvalidControlAddress {
        reason: String,
    },
    ControlPairingMismatch {
        expected: ControlAddress,
    },
}

impl fmt::Display for MetadataValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(error) => {
                write!(formatter, "invalid OAuth metadata JSON: {error}")
            }
            Self::IssuerMismatch { expected } => write!(
                formatter,
                "OAuth metadata issuer does not match configured management origin `{expected}`"
            ),
            Self::InvalidUrl { field, reason } => {
                write!(formatter, "OAuth metadata `{field}` is invalid: {reason}")
            }
            Self::InvalidControlAddress { reason } => {
                write!(
                    formatter,
                    "OAuth metadata `runewarp_control` is invalid: {reason}"
                )
            }
            Self::ControlPairingMismatch { expected } => write!(
                formatter,
                "OAuth metadata `runewarp_control` does not match expected paired Control address `{expected}`"
            ),
        }
    }
}

impl std::error::Error for MetadataValidationError {}

/// Parses and validates RFC 8414 authorization server metadata against `origin`.
pub fn parse_and_verify_metadata(
    body: &[u8],
    origin: &ManagementOrigin,
) -> Result<VerifiedMetadata, MetadataValidationError> {
    let raw: RawAuthorizationServerMetadata = serde_json::from_slice(body)
        .map_err(|error| MetadataValidationError::InvalidJson(error.to_string()))?;

    let expected_issuer = origin.https_origin();
    if raw.issuer != expected_issuer {
        return Err(MetadataValidationError::IssuerMismatch {
            expected: expected_issuer,
        });
    }

    let device_authorization_endpoint = validate_origin_https_url(
        "device_authorization_endpoint",
        &raw.device_authorization_endpoint,
        origin,
    )?;
    let token_endpoint = validate_origin_https_url("token_endpoint", &raw.token_endpoint, origin)?;
    let runewarp_control = validate_runewarp_control(&raw.runewarp_control, origin)?;

    Ok(VerifiedMetadata {
        issuer: raw.issuer,
        device_authorization_endpoint,
        token_endpoint,
        runewarp_control,
    })
}

/// Validates that `raw` is an `https://` URL with the exact same normalized host and exact
/// effective port as `origin`, with no userinfo, fragment, or IP literal.
pub(crate) fn validate_origin_https_url(
    field: &'static str,
    raw: &str,
    origin: &ManagementOrigin,
) -> Result<Url, MetadataValidationError> {
    if raw.is_empty() || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must not be empty or contain whitespace or control characters",
        });
    }
    if raw.contains('#') {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must not contain a fragment",
        });
    }

    // Validate raw scheme and authority before `Url::parse` so WHATWG normalization cannot
    // rewrite forms like `https:///@host/path` or `https://\@host/path`.
    let Some(after_scheme) = raw.strip_prefix("https://") else {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must start with https://",
        });
    };
    if after_scheme.is_empty() || after_scheme.starts_with('/') || after_scheme.starts_with('\\') {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must have a non-empty host authority immediately after https://",
        });
    }
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL authority must not contain userinfo, backslashes, or IPv6 literals",
        });
    }
    let raw_host = authority.split(':').next().unwrap_or_default();
    if raw_host.ends_with("..") {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL host must not end with multiple dots",
        });
    }

    let url = Url::parse(raw).map_err(|_| MetadataValidationError::InvalidUrl {
        field,
        reason: "URL could not be parsed",
    })?;

    if url.scheme() != "https" {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must use the https scheme",
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must not contain userinfo",
        });
    }
    if url.fragment().is_some() {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must not contain a fragment",
        });
    }

    let Some(Host::Domain(domain)) = url.host() else {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL must use a DNS hostname, not an IP literal",
        });
    };
    let normalized_host = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if normalized_host != origin.host() {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL host does not match the configured management origin",
        });
    }

    if url.port_or_known_default() != Some(origin.port()) {
        return Err(MetadataValidationError::InvalidUrl {
            field,
            reason: "URL port does not match the configured management origin",
        });
    }

    Ok(url)
}

fn validate_runewarp_control(
    raw: &str,
    origin: &ManagementOrigin,
) -> Result<ControlAddress, MetadataValidationError> {
    if raw.is_empty()
        || raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('[')
        || raw.contains(']')
        || raw.contains("..")
    {
        return Err(MetadataValidationError::InvalidControlAddress {
            reason: "must be a valid Control address in `host[:port]` form".to_owned(),
        });
    }

    let parsed = ControlAddress::parse(raw).map_err(|error| {
        MetadataValidationError::InvalidControlAddress {
            reason: error.to_string(),
        }
    })?;

    let expected = origin.expected_control_address();
    if &parsed != expected {
        return Err(MetadataValidationError::ControlPairingMismatch {
            expected: expected.clone(),
        });
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MetadataValidationError, parse_and_verify_metadata};
    use crate::ControlAddress;
    use crate::cloud::ManagementOrigin;

    fn origin(raw: &str) -> ManagementOrigin {
        ManagementOrigin::parse(raw).unwrap()
    }

    #[test]
    fn accepts_valid_metadata_for_default_and_custom_port() {
        let default_origin = origin("cloud.example.test");
        let body = serde_json::to_vec(&json!({
            "issuer": "https://cloud.example.test",
            "device_authorization_endpoint": "https://cloud.example.test/oauth/device/code",
            "token_endpoint": "https://cloud.example.test/oauth/token",
            "runewarp_control": "control.example.test",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:device_code"]
        }))
        .unwrap();
        let verified = parse_and_verify_metadata(&body, &default_origin).unwrap();
        assert_eq!(verified.issuer, "https://cloud.example.test");
        assert_eq!(
            verified.runewarp_control,
            ControlAddress::parse("control.example.test").unwrap()
        );

        let port_origin = origin("cloud.staging.example.test:8443");
        let body = serde_json::to_vec(&json!({
            "issuer": "https://cloud.staging.example.test:8443",
            "device_authorization_endpoint": "https://cloud.staging.example.test:8443/oauth/device",
            "token_endpoint": "https://cloud.staging.example.test:8443/oauth/token",
            "runewarp_control": "control.staging.example.test:8443"
        }))
        .unwrap();
        let verified = parse_and_verify_metadata(&body, &port_origin).unwrap();
        assert_eq!(
            verified.runewarp_control,
            ControlAddress::parse("control.staging.example.test:8443").unwrap()
        );
    }

    #[test]
    fn rejects_issuer_mismatches() {
        let origin = origin("cloud.example.test");
        for bad_issuer in [
            "https://cloud.example.test/",
            "https://cloud.example.test:443",
            "https://cloud.example.test:8443",
            "https://cloud.example.test/path",
            "https://cloud.example.test?a=1",
            "https://cloud.example.test#frag",
            "https://user@cloud.example.test",
            "https:///@cloud.example.test",
            "https://\\@cloud.example.test",
            "http://cloud.example.test",
            "https://evil.example.test",
        ] {
            let body = serde_json::to_vec(&json!({
                "issuer": bad_issuer,
                "device_authorization_endpoint": "https://cloud.example.test/oauth/device",
                "token_endpoint": "https://cloud.example.test/oauth/token",
                "runewarp_control": "control.example.test"
            }))
            .unwrap();
            assert_eq!(
                parse_and_verify_metadata(&body, &origin).unwrap_err(),
                MetadataValidationError::IssuerMismatch {
                    expected: "https://cloud.example.test".to_owned(),
                },
                "issuer: {bad_issuer}"
            );
        }
    }

    #[test]
    fn rejects_invalid_device_and_token_endpoints() {
        let origin = origin("cloud.example.test:8443");
        for bad_url in [
            "http://cloud.example.test:8443/oauth/device",
            "https://cloud.example.test/oauth/device",
            "https://cloud.example.test:9443/oauth/device",
            "https://other.example.test:8443/oauth/device",
            "https://127.0.0.1:8443/oauth/device",
            "https://user@cloud.example.test:8443/oauth/device",
            "https://@cloud.example.test:8443/oauth/device",
            "https:///@cloud.example.test:8443/oauth/device",
            "https://\\@cloud.example.test:8443/oauth/device",
            "https://cloud.example.test:8443\\@evil.example.test/oauth/device",
            "https://cloud.example.test:8443/oauth/device#frag",
            "https://cloud.example.test:8443/oauth/device#",
            " https://cloud.example.test:8443/oauth/device",
        ] {
            let device_body = serde_json::to_vec(&json!({
                "issuer": "https://cloud.example.test:8443",
                "device_authorization_endpoint": bad_url,
                "token_endpoint": "https://cloud.example.test:8443/oauth/token",
                "runewarp_control": "control.example.test:8443"
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_metadata(&device_body, &origin),
                    Err(MetadataValidationError::InvalidUrl {
                        field: "device_authorization_endpoint",
                        ..
                    })
                ),
                "device_authorization_endpoint: {bad_url}"
            );

            let token_body = serde_json::to_vec(&json!({
                "issuer": "https://cloud.example.test:8443",
                "device_authorization_endpoint": "https://cloud.example.test:8443/oauth/device",
                "token_endpoint": bad_url,
                "runewarp_control": "control.example.test:8443"
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_metadata(&token_body, &origin),
                    Err(MetadataValidationError::InvalidUrl {
                        field: "token_endpoint",
                        ..
                    })
                ),
                "token_endpoint: {bad_url}"
            );
        }
    }

    #[test]
    fn rejects_control_pairing_swaps_and_malformed_control_addresses() {
        // Production -> staging swap
        let prod = origin("cloud.example.test");
        let body = serde_json::to_vec(&json!({
            "issuer": "https://cloud.example.test",
            "device_authorization_endpoint": "https://cloud.example.test/oauth/device",
            "token_endpoint": "https://cloud.example.test/oauth/token",
            "runewarp_control": "control.staging.example.test"
        }))
        .unwrap();
        assert!(matches!(
            parse_and_verify_metadata(&body, &prod),
            Err(MetadataValidationError::ControlPairingMismatch { .. })
        ));

        // Staging -> production swap
        let staging = origin("cloud.staging.example.test");
        let body = serde_json::to_vec(&json!({
            "issuer": "https://cloud.staging.example.test",
            "device_authorization_endpoint": "https://cloud.staging.example.test/oauth/device",
            "token_endpoint": "https://cloud.staging.example.test/oauth/token",
            "runewarp_control": "control.example.test"
        }))
        .unwrap();
        assert!(matches!(
            parse_and_verify_metadata(&body, &staging),
            Err(MetadataValidationError::ControlPairingMismatch { .. })
        ));

        // Port swap and arbitrary sibling host
        let custom_port = origin("cloud.example.test:8443");
        for swapped in [
            "control.example.test",
            "control.example.test:9443",
            "api.example.test:8443",
            "cloud.example.test:8443",
        ] {
            let body = serde_json::to_vec(&json!({
                "issuer": "https://cloud.example.test:8443",
                "device_authorization_endpoint": "https://cloud.example.test:8443/oauth/device",
                "token_endpoint": "https://cloud.example.test:8443/oauth/token",
                "runewarp_control": swapped
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_metadata(&body, &custom_port),
                    Err(MetadataValidationError::ControlPairingMismatch { .. })
                ),
                "swapped control: {swapped}"
            );
        }

        // Malformed control addresses
        for malformed in [
            "https://control.example.test",
            "control.example.test/v1",
            "user@control.example.test",
            "127.0.0.1:443",
            "control.example.test:0",
            "control.example.test..",
        ] {
            let body = serde_json::to_vec(&json!({
                "issuer": "https://cloud.example.test",
                "device_authorization_endpoint": "https://cloud.example.test/oauth/device",
                "token_endpoint": "https://cloud.example.test/oauth/token",
                "runewarp_control": malformed
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_metadata(&body, &prod),
                    Err(MetadataValidationError::InvalidControlAddress { .. })
                ),
                "malformed control: {malformed}"
            );
        }
    }
}
