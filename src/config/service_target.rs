//! Service target URLs: `tcp://HOST:PORT`. The target names only the transport to the Local
//! backend; `visitor-tls` sets the TLS mode.

use std::net::{Ipv4Addr, Ipv6Addr};

/// What a URL's scheme selects.
enum Transport {
    Tcp,
    Udp,
}

/// Parses a Service target and returns its `HOST:PORT`, with IPv6 literals kept bracketed,
/// ready for a TCP connect. Each error reads after the field name, as in
/// "`service[].backend` must ...".
pub(crate) fn parse_service_target(value: &str) -> Result<String, String> {
    if value.contains(',') {
        return Err(format!(
            "`{value}` is a target list; lists are reserved for future use, so give one target"
        ));
    }
    match split_url(value)? {
        (Transport::Tcp, address) => {
            validate_host_port(value, address)?;
            Ok(address.to_owned())
        }
        (Transport::Udp, _) => Err(format!(
            "`{value}` uses the reserved scheme `udp://`, which is not supported yet; use tcp://HOST:PORT"
        )),
    }
}

fn split_url(value: &str) -> Result<(Transport, &str), String> {
    let Some((scheme, address)) = value.split_once("://") else {
        return Err(missing_scheme_message(value));
    };
    match scheme.to_ascii_lowercase().as_str() {
        "tcp" => Ok((Transport::Tcp, address)),
        "udp" => Ok((Transport::Udp, address)),
        "http" | "https" => Err(format!(
            "`{value}` uses `{scheme}://`, but Runewarp forwards TCP, not HTTP; use tcp://HOST:PORT, with visitor-tls = \"terminate\" when the app speaks plain HTTP"
        )),
        _ => Err(format!(
            "`{value}` has an unsupported scheme `{scheme}://`; use tcp://HOST:PORT"
        )),
    }
}

/// What one or two URLs name, by transport.
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ByTransport<T> {
    pub(crate) tcp: Option<T>,
    pub(crate) udp: Option<T>,
}

/// Parses a Service's backends into `HOST:PORT`.
#[cfg(test)]
pub(crate) fn parse_backends(urls: &[String]) -> Result<ByTransport<String>, String> {
    parse_urls(urls, |value, address| {
        validate_host_port(value, address)?;
        Ok(address.to_owned())
    })
}

/// Parses a Forward's listens.
#[cfg(test)]
pub(crate) fn parse_listens(urls: &[String]) -> Result<ByTransport<super::peers::Listen>, String> {
    use super::peers::Listen;
    parse_urls(urls, |value, address| {
        let (host, port) = split_host_port(value, address)?;
        let port = parse_port(value, port)?;
        if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
            return Ok(Listen::Loopback(port));
        }
        host.parse()
            .map(|host| Listen::Address(std::net::SocketAddr::new(host, port)))
            .map_err(|_| {
                format!("`{value}` must be an IP address, `localhost` or left out, with a port")
            })
    })
}

/// At most one URL per transport, each address read by `parse` from the whole URL and its part
/// after the scheme. Each error reads after the field name.
#[cfg(test)]
fn parse_urls<T>(
    urls: &[String],
    parse: impl Fn(&str, &str) -> Result<T, String>,
) -> Result<ByTransport<T>, String> {
    let mut parsed = ByTransport {
        tcp: None,
        udp: None,
    };
    if urls.is_empty() {
        return Err("must not be empty".to_owned());
    }
    for value in urls {
        if value.contains(',') {
            return Err(format!("`{value}` must be one URL; write two as a list"));
        }
        let (transport, address) = split_url(value)?;
        let slot = match transport {
            Transport::Tcp => &mut parsed.tcp,
            Transport::Udp => &mut parsed.udp,
        };
        if slot.replace(parse(value, address)?).is_some() {
            return Err("takes at most one tcp:// and one udp:// URL".to_owned());
        }
    }
    Ok(parsed)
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
    let (host, port) = split_host_port(value, address)?;
    if !address.starts_with('[') && host.parse::<Ipv4Addr>().is_err() && !is_hostname(host) {
        return Err(format!("`{value}` has an invalid host `{host}`"));
    }
    parse_port(value, port).map(|_| ())
}

/// Splits `HOST:PORT`. An IPv6 host comes back valid and without its brackets; callers check any
/// other host.
fn split_host_port<'a>(value: &str, address: &'a str) -> Result<(&'a str, &'a str), String> {
    let invalid = || invalid_target_message(value);
    if let Some(rest) = address.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(invalid)?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(format!("`{value}` has an invalid IPv6 address `{host}`"));
        }
        return Ok((host, port));
    }
    let (host, port) = address.rsplit_once(':').ok_or_else(invalid)?;
    if host.contains(':') {
        return Err(format!(
            "`{value}` has an IPv6 address without brackets; write it as [{host}]:{port}"
        ));
    }
    Ok((host, port))
}

fn parse_port(value: &str, port: &str) -> Result<u16, String> {
    match port.parse::<u16>() {
        Ok(number) if number != 0 && port.bytes().all(|byte| byte.is_ascii_digit()) => Ok(number),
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
