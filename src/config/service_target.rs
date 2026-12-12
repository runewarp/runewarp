//! Service target URLs: `tcp://HOST:PORT`. The target names only the transport to the Local
//! backend; `visitor-tls` sets the TLS mode.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Parses a Service target and returns its `HOST:PORT`, with IPv6 literals kept bracketed,
/// ready for a TCP connect. Each error reads after the field name, as in
/// "`service[].backend` must ...".
pub(crate) fn parse_service_target(value: &str) -> Result<String, String> {
    if value.contains(',') {
        return Err(format!(
            "`{value}` is a target list; lists are reserved for future use, so give one target"
        ));
    }
    let Some((scheme, address)) = value.split_once("://") else {
        return Err(missing_scheme_message(value));
    };
    match scheme.to_ascii_lowercase().as_str() {
        "tcp" => {}
        "udp" => {
            return Err(format!(
                "`{value}` uses the reserved scheme `udp://`, which is not supported yet; use tcp://HOST:PORT"
            ));
        }
        "http" | "https" => {
            return Err(format!(
                "`{value}` uses `{scheme}://`, but Runewarp forwards TCP, not HTTP; use tcp://HOST:PORT, with visitor-tls = \"terminate\" when the app speaks plain HTTP"
            ));
        }
        _ => {
            return Err(format!(
                "`{value}` has an unsupported scheme `{scheme}://`; use tcp://HOST:PORT"
            ));
        }
    }
    validate_host_port(value, address)?;
    Ok(address.to_owned())
}

/// The message for a target without `SCHEME://`, with the `tcp://` spelling when `value` is a
/// valid `HOST:PORT`.
fn missing_scheme_message(value: &str) -> String {
    if validate_host_port(value, value).is_ok() {
        format!("`{value}` needs a scheme: use tcp://{value}")
    } else {
        invalid_target_message(value)
    }
}

fn invalid_target_message(value: &str) -> String {
    format!("`{value}` must be tcp://HOST:PORT")
}

fn validate_host_port(value: &str, address: &str) -> Result<(), String> {
    let invalid = || invalid_target_message(value);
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
        Ok(number) if number != 0 && port.bytes().all(|byte| byte.is_ascii_digit()) => Ok(()),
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
