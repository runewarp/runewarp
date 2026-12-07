//! Service target URLs: `tcp://HOST:PORT` (Terminate mode) or `tls://HOST:PORT` (TLS
//! passthrough). The scheme states what the Local backend receives.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::EndpointTlsMode;

/// A parsed Service target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceTarget {
    pub(crate) mode: EndpointTlsMode,
    /// `HOST:PORT`, with IPv6 literals kept bracketed, ready for a TCP connect.
    pub(crate) address: String,
}

/// Why a target is invalid. Each message reads after the field name, as in
/// "`service[].backend` must ...".
pub(crate) fn parse_service_target(value: &str) -> Result<ServiceTarget, String> {
    if value.contains(',') {
        return Err(format!(
            "`{value}` is a target list; lists are reserved for future use, so give one target"
        ));
    }
    let Some((scheme, address)) = value.split_once("://") else {
        return Err(missing_scheme_message(value));
    };
    let mode = match scheme.to_ascii_lowercase().as_str() {
        "tcp" => EndpointTlsMode::Terminate,
        "tls" => EndpointTlsMode::Passthrough,
        "quic" | "udp" | "dtls" => {
            return Err(format!(
                "`{value}` uses the reserved scheme `{scheme}://`, which is not supported yet; use tcp:// or tls://"
            ));
        }
        "http" | "https" => {
            return Err(format!(
                "`{value}` uses `{scheme}://`, but Runewarp forwards TCP, not HTTP; use tcp://HOST:PORT when the app speaks plain HTTP (Runewarp terminates TLS) or tls://HOST:PORT when the app serves TLS itself"
            ));
        }
        _ => {
            return Err(format!(
                "`{value}` has an unsupported scheme `{scheme}://`; use tcp:// or tls://"
            ));
        }
    };
    validate_host_port(value, address)?;
    Ok(ServiceTarget {
        mode,
        address: address.to_owned(),
    })
}

/// The message for a target without `SCHEME://`, with the new spelling when `value` is a valid
/// `HOST:PORT`.
pub(crate) fn missing_scheme_message(value: &str) -> String {
    if validate_host_port(value, value).is_ok() {
        format!(
            "`{value}` needs a scheme: use \"tls://{value}\" for TLS passthrough (the meaning without tls-mode) or \"tcp://{value}\" for Terminate mode"
        )
    } else {
        format!("`{value}` must be tcp://HOST:PORT or tls://HOST:PORT")
    }
}

/// Whether `value` is a scheme-less `HOST:PORT` that would be valid with a scheme.
pub(crate) fn is_scheme_less_host_port(value: &str) -> bool {
    !value.contains("://") && validate_host_port(value, value).is_ok()
}

fn validate_host_port(value: &str, address: &str) -> Result<(), String> {
    let invalid = || format!("`{value}` must be tcp://HOST:PORT or tls://HOST:PORT");
    let port = if let Some(rest) = address.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(invalid)?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(format!("`{value}` has an invalid IPv6 address `{host}`"));
        }
        port
    } else {
        let (host, port) = address.rsplit_once(':').ok_or_else(invalid)?;
        if host.contains(':') {
            return Err(format!(
                "`{value}` has an IPv6 address without brackets; write it as [{host}]:{port}"
            ));
        }
        if host.parse::<Ipv4Addr>().is_err() && !is_hostname(host) {
            return Err(format!("`{value}` has an invalid host `{host}`"));
        }
        port
    };
    match port.parse::<u16>() {
        Ok(port) if port != 0 => Ok(()),
        _ => Err(format!(
            "`{value}` has an invalid port `{port}`; use 1-65535"
        )),
    }
}

/// A DNS hostname: dot-separated labels of ASCII letters, digits, `-` and `_`.
fn is_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::{EndpointTlsMode, parse_service_target};

    #[test]
    fn accepts_hostnames_and_ip_literals() {
        for (value, mode, address) in [
            (
                "tcp://localhost:80",
                EndpointTlsMode::Terminate,
                "localhost:80",
            ),
            (
                "TLS://10.0.0.1:443",
                EndpointTlsMode::Passthrough,
                "10.0.0.1:443",
            ),
            (
                "tls://[fe80::1]:65535",
                EndpointTlsMode::Passthrough,
                "[fe80::1]:65535",
            ),
            (
                "tcp://app_1.internal.:8080",
                EndpointTlsMode::Terminate,
                "app_1.internal.:8080",
            ),
        ] {
            let target = parse_service_target(value).expect(value);
            assert_eq!((target.mode, target.address.as_str()), (mode, address));
        }
    }

    #[test]
    fn rejects_malformed_addresses() {
        for value in [
            "tcp://",
            "tcp://host",
            "tcp://:80",
            "tcp://host:",
            "tcp://host:65536",
            "tcp://host:80/path",
            "tcp://user@host:80",
            "tcp://[::1:80",
            "tcp://[not-v6]:80",
            "tcp://bad host:80",
        ] {
            assert!(parse_service_target(value).is_err(), "{value}");
        }
    }
}
