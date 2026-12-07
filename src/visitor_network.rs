//! Per-Tunnel Visitor source network allowlist matching.
//!
//! Kept separate from [`crate::TrustedNetwork`] (PROXY protocol v2 peer trust) so allowlist
//! rules such as IPv4-mapped source normalization cannot widen peer-trust checks.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// One CIDR entry in a Tunnel's `visitor-networks` allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisitorNetwork {
    network: IpAddr,
    prefix: u8,
}

/// Why a `visitor-networks` entry failed CIDR parsing.
///
/// Display messages never include the raw input value so Managed-mode rejection logs stay
/// value-free; Static config callers wrap the error with the offending input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseVisitorNetworkError {
    BareIpv4,
    BareIpv6,
    MissingPrefix,
    InvalidIp,
    InvalidPrefix,
    Ipv4MappedIpv6,
}

impl fmt::Display for ParseVisitorNetworkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BareIpv4 => {
                formatter.write_str("must use CIDR notation (add `/32` for a single IPv4 address)")
            }
            Self::BareIpv6 => {
                formatter.write_str("must use CIDR notation (add `/128` for a single IPv6 address)")
            }
            Self::MissingPrefix => formatter.write_str("must use CIDR notation"),
            Self::InvalidIp => formatter.write_str("contains an invalid IP address"),
            Self::InvalidPrefix => formatter.write_str("contains an invalid prefix length"),
            Self::Ipv4MappedIpv6 => {
                formatter.write_str("IPv4-mapped IPv6 CIDRs are not allowed; use an IPv4 CIDR")
            }
        }
    }
}

impl std::error::Error for ParseVisitorNetworkError {}

impl VisitorNetwork {
    /// Whether `source` falls inside this CIDR.
    ///
    /// An IPv4-mapped IPv6 source (`::ffff:a.b.c.d`) is normalized to its IPv4 address before
    /// matching, so it matches IPv4 CIDRs and never matches IPv6 CIDRs (including `::/0`).
    pub fn contains(self, source: IpAddr) -> bool {
        let source = normalize_source(source);
        match (self.network, source) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = ipv4_mask(self.prefix);
                (u32::from(address) & mask) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = ipv6_mask(self.prefix);
                (u128::from(address) & mask) == u128::from(network)
            }
            _ => false,
        }
    }

    /// Whether `source` is allowed by an optional Tunnel allowlist.
    ///
    /// `None` means the allowlist is unset (every source allowed). `Some(&[])` refuses every
    /// source.
    pub fn list_allows(networks: Option<&[Self]>, source: IpAddr) -> bool {
        match networks {
            None => true,
            Some(networks) => networks.iter().any(|network| network.contains(source)),
        }
    }
}

impl fmt::Display for VisitorNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for VisitorNetwork {
    type Err = ParseVisitorNetworkError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some((address_str, prefix_str)) = value.split_once('/') else {
            return match value.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => Err(ParseVisitorNetworkError::BareIpv4),
                Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
                    Err(ParseVisitorNetworkError::Ipv4MappedIpv6)
                }
                Ok(IpAddr::V6(_)) => Err(ParseVisitorNetworkError::BareIpv6),
                Err(_) => Err(ParseVisitorNetworkError::MissingPrefix),
            };
        };

        let address = address_str
            .parse::<IpAddr>()
            .map_err(|_| ParseVisitorNetworkError::InvalidIp)?;

        if let IpAddr::V6(v6) = address
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(ParseVisitorNetworkError::Ipv4MappedIpv6);
        }

        if prefix_str.is_empty() || !prefix_str.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseVisitorNetworkError::InvalidPrefix);
        }
        let prefix = prefix_str
            .parse::<u8>()
            .map_err(|_| ParseVisitorNetworkError::InvalidPrefix)?;
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        if prefix > maximum {
            return Err(ParseVisitorNetworkError::InvalidPrefix);
        }

        let network = match address {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & ipv4_mask(prefix))),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & ipv6_mask(prefix))),
        };
        Ok(Self { network, prefix })
    }
}

fn normalize_source(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{ParseVisitorNetworkError, VisitorNetwork};

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid IP literal")
    }

    fn cidr(value: &str) -> VisitorNetwork {
        value.parse().expect("valid CIDR literal")
    }

    #[test]
    fn matches_ipv4_and_ipv6_cidrs_and_mixed_families() {
        let v4 = cidr("203.0.113.0/24");
        assert!(v4.contains(ip("203.0.113.0")));
        assert!(v4.contains(ip("203.0.113.42")));
        assert!(v4.contains(ip("203.0.113.255")));
        assert!(!v4.contains(ip("203.0.114.1")));
        assert!(!v4.contains(ip("2001:db8::1")));

        let v6 = cidr("2001:db8::/32");
        assert!(v6.contains(ip("2001:db8::1")));
        assert!(v6.contains(ip("2001:db8:ffff::1")));
        assert!(!v6.contains(ip("2001:db9::1")));
        assert!(!v6.contains(ip("203.0.113.42")));

        let mixed = [v4, v6];
        assert!(VisitorNetwork::list_allows(Some(&mixed), ip("203.0.113.9")));
        assert!(VisitorNetwork::list_allows(Some(&mixed), ip("2001:db8::9")));
        assert!(!VisitorNetwork::list_allows(
            Some(&mixed),
            ip("198.51.100.1")
        ));
        assert!(!VisitorNetwork::list_allows(
            Some(&mixed),
            ip("2001:db9::1")
        ));
    }

    #[test]
    fn supports_zero_prefix_and_host_prefixes_and_masks_host_bits() {
        let all_v4 = cidr("0.0.0.0/0");
        assert!(all_v4.contains(ip("192.0.2.1")));
        assert!(!all_v4.contains(ip("2001:db8::1")));

        let all_v6 = cidr("::/0");
        assert!(all_v6.contains(ip("2001:db8::1")));
        assert!(!all_v6.contains(ip("192.0.2.1")));

        let host_v4 = cidr("192.0.2.7/32");
        assert!(host_v4.contains(ip("192.0.2.7")));
        assert!(!host_v4.contains(ip("192.0.2.8")));

        let host_v6 = cidr("2001:db8::7/128");
        assert!(host_v6.contains(ip("2001:db8::7")));
        assert!(!host_v6.contains(ip("2001:db8::8")));

        // Host bits set are masked to the network prefix.
        let v4_with_host_bits = cidr("203.0.113.55/24");
        assert!(v4_with_host_bits.contains(ip("203.0.113.1")));
        assert!(v4_with_host_bits.contains(ip("203.0.113.55")));
        assert!(!v4_with_host_bits.contains(ip("203.0.114.55")));

        let v6_with_host_bits = cidr("2001:db8::abcd/32");
        assert!(v6_with_host_bits.contains(ip("2001:db8::1")));
        assert!(!v6_with_host_bits.contains(ip("2001:db9::abcd")));
    }

    #[test]
    fn ipv4_mapped_ipv6_sources_match_ipv4_cidrs_and_never_ipv6_cidrs() {
        let mapped = ip("::ffff:203.0.113.42");
        assert!(cidr("203.0.113.0/24").contains(mapped));
        assert!(cidr("0.0.0.0/0").contains(mapped));
        assert!(!cidr("198.51.100.0/24").contains(mapped));
        assert!(!cidr("::/0").contains(mapped));
    }

    #[test]
    fn rejects_bare_ips_with_prefix_hint() {
        let v4_err = "203.0.113.42".parse::<VisitorNetwork>().unwrap_err();
        assert_eq!(v4_err, ParseVisitorNetworkError::BareIpv4);
        assert!(v4_err.to_string().contains("/32"));

        let v6_err = "2001:db8::1".parse::<VisitorNetwork>().unwrap_err();
        assert_eq!(v6_err, ParseVisitorNetworkError::BareIpv6);
        assert!(v6_err.to_string().contains("/128"));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_cidr_literals() {
        for literal in [
            "::ffff:203.0.113.0/120",
            "::ffff:203.0.113.42/128",
            "::ffff:0:0/96",
            "::ffff:0:0/64",
            "::ffff:203.0.113.42",
        ] {
            assert_eq!(
                literal.parse::<VisitorNetwork>(),
                Err(ParseVisitorNetworkError::Ipv4MappedIpv6),
                "{literal}"
            );
        }
    }

    #[test]
    fn rejects_malformed_cidrs() {
        for bad in [
            "",
            "not-a-cidr",
            "203.0.113.0/",
            "203.0.113.0/33",
            "203.0.113.0/-1",
            "203.0.113.0/+24",
            "203.0.113.0/24 ",
            " 203.0.113.0/24",
            "2001:db8::/129",
            "203.0.113.0/24/1",
            "[2001:db8::]/32",
        ] {
            assert!(bad.parse::<VisitorNetwork>().is_err(), "{bad}");
        }
    }

    #[test]
    fn list_allows_distinguishes_omitted_from_empty() {
        assert!(VisitorNetwork::list_allows(None, ip("203.0.113.1")));
        assert!(!VisitorNetwork::list_allows(Some(&[]), ip("203.0.113.1")));
    }
}
