use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::hostname::validate_public_hostname;
use crate::{ControlAddress, PublicHostnameError};

/// Default management origin hostname.
pub const DEFAULT_MANAGEMENT_HOST: &str = "cloud.runewarp.com";

/// Default HTTPS port for management requests.
pub const DEFAULT_MANAGEMENT_PORT: u16 = 443;

/// Environment variable overriding the management origin.
pub const RUNEWARP_CLOUD_ENV: &str = "RUNEWARP_CLOUD";

/// Verified management origin in canonical `cloud.<suffix>[:<port>]` form.
///
/// Always uses HTTPS. The host must start with `cloud.` followed by a suffix of at least two
/// valid DNS labels so its paired Control address (`control.<suffix>`) on the exact same port
/// is well-defined.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ManagementOrigin {
    host: String,
    port: u16,
    expected_control: ControlAddress,
}

impl Default for ManagementOrigin {
    fn default() -> Self {
        Self::parse(DEFAULT_MANAGEMENT_HOST)
            .expect("DEFAULT_MANAGEMENT_HOST is a valid management origin")
    }
}

impl ManagementOrigin {
    /// Parses a management origin from `host[:port]`, rejecting malformed input before
    /// hostname normalization.
    pub fn parse(raw: &str) -> Result<Self, ManagementOriginError> {
        if raw.is_empty() {
            return Err(ManagementOriginError::Empty);
        }
        if raw.chars().any(char::is_whitespace) {
            return Err(ManagementOriginError::Whitespace);
        }
        if raw.contains("://") {
            return Err(ManagementOriginError::Scheme);
        }
        if raw.contains('@') {
            return Err(ManagementOriginError::Userinfo);
        }
        if raw.contains('/') {
            return Err(ManagementOriginError::Path);
        }
        if raw.contains('?') {
            return Err(ManagementOriginError::Query);
        }
        if raw.contains('#') {
            return Err(ManagementOriginError::Fragment);
        }
        if raw.contains('[') || raw.contains(']') {
            return Err(ManagementOriginError::IpLiteral);
        }

        let (raw_host, port) = match raw.split_once(':') {
            Some((host_part, port_part)) => {
                if port_part.contains(':') {
                    // Bare IPv6 literal such as `::1` or multiple colons.
                    return if raw.parse::<IpAddr>().is_ok() {
                        Err(ManagementOriginError::IpLiteral)
                    } else {
                        Err(ManagementOriginError::InvalidPort)
                    };
                }
                if host_part.is_empty() {
                    return Err(ManagementOriginError::MissingHost);
                }
                let port = parse_port(port_part)?;
                (host_part, port)
            }
            None => (raw, DEFAULT_MANAGEMENT_PORT),
        };

        if raw_host.ends_with("..") {
            return Err(ManagementOriginError::MultipleTrailingDots);
        }
        let host_without_trailing_dot = raw_host.strip_suffix('.').unwrap_or(raw_host);
        if host_without_trailing_dot.is_empty() {
            return Err(ManagementOriginError::MissingHost);
        }
        if host_without_trailing_dot.parse::<IpAddr>().is_ok() {
            return Err(ManagementOriginError::IpLiteral);
        }

        let host =
            validate_public_hostname(host_without_trailing_dot).map_err(|error| match error {
                PublicHostnameError::IpLiteral => ManagementOriginError::IpLiteral,
                other => ManagementOriginError::InvalidHostname(other),
            })?;

        let Some(suffix) = host.strip_prefix("cloud.") else {
            return Err(ManagementOriginError::UnsupportedHostShape);
        };
        if !suffix.contains('.') {
            return Err(ManagementOriginError::UnsupportedHostShape);
        }

        let control_raw = format!("control.{suffix}:{port}");
        let expected_control = ControlAddress::parse(&control_raw)
            .map_err(|_| ManagementOriginError::UnsupportedHostShape)?;

        Ok(Self {
            host,
            port,
            expected_control,
        })
    }

    /// Resolves the management origin from an optional `--cloud` flag and an optional
    /// `RUNEWARP_CLOUD` value. The flag beats the environment; an empty environment value
    /// counts as unset and falls back to [`DEFAULT_MANAGEMENT_HOST`].
    pub fn resolve(flag: Option<&str>, env: Option<&str>) -> Result<Self, ManagementOriginError> {
        if let Some(flag_value) = flag {
            return Self::parse(flag_value);
        }
        if let Some(env_value) = env.filter(|value| !value.is_empty()) {
            return Self::parse(env_value);
        }
        Ok(Self::default())
    }

    /// Resolves the management origin from an optional `--cloud` flag and an optional raw
    /// `RUNEWARP_CLOUD` OS value. When `--cloud` is set, the environment value is ignored and
    /// never UTF-8 decoded.
    pub fn resolve_os(
        flag: Option<&str>,
        env: Option<OsString>,
    ) -> Result<Self, ManagementOriginResolveError> {
        if let Some(flag_value) = flag {
            return Self::parse(flag_value).map_err(ManagementOriginResolveError::InvalidFlag);
        }
        if let Some(raw_env) = env {
            let value = raw_env
                .into_string()
                .map_err(|_| ManagementOriginResolveError::NonUtf8Env)?;
            if !value.is_empty() {
                return Self::parse(&value).map_err(ManagementOriginResolveError::InvalidEnv);
            }
        }
        Ok(Self::default())
    }

    /// Normalized lowercase DNS hostname without any trailing dot.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Effective HTTPS port (defaults to 443).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Canonical `host` (for port 443) or `host:port` authority.
    pub fn authority(&self) -> String {
        if self.port == DEFAULT_MANAGEMENT_PORT {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Canonical HTTPS origin (`https://<host>` for port 443, `https://<host>:<port>` otherwise).
    pub fn https_origin(&self) -> String {
        format!("https://{}", self.authority())
    }

    /// Full RFC 8414 OAuth authorization server metadata URL for this origin.
    pub fn metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-authorization-server",
            self.https_origin()
        )
    }

    /// Exact paired Control address (`control.<suffix>` on the exact same port).
    pub fn expected_control_address(&self) -> &ControlAddress {
        &self.expected_control
    }
}

impl fmt::Display for ManagementOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.authority())
    }
}

impl FromStr for ManagementOrigin {
    type Err = ManagementOriginError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

fn parse_port(raw_port: &str) -> Result<u16, ManagementOriginError> {
    if raw_port.is_empty() || !raw_port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ManagementOriginError::InvalidPort);
    }
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| ManagementOriginError::InvalidPort)?;
    if port == 0 {
        return Err(ManagementOriginError::InvalidPort);
    }
    Ok(port)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagementOriginError {
    Empty,
    Whitespace,
    Scheme,
    Userinfo,
    Path,
    Query,
    Fragment,
    MissingHost,
    InvalidPort,
    IpLiteral,
    MultipleTrailingDots,
    InvalidHostname(PublicHostnameError),
    UnsupportedHostShape,
}

impl fmt::Display for ManagementOriginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("management origin must not be empty"),
            Self::Whitespace => formatter.write_str("management origin must not contain whitespace"),
            Self::Scheme => formatter.write_str(
                "management origin must be `host[:port]`, not a URL with a scheme",
            ),
            Self::Userinfo => {
                formatter.write_str("management origin must not contain userinfo (`@`)")
            }
            Self::Path => formatter.write_str("management origin must not contain a path"),
            Self::Query => formatter.write_str("management origin must not contain a query"),
            Self::Fragment => formatter.write_str("management origin must not contain a fragment"),
            Self::MissingHost => formatter.write_str("management origin host must not be empty"),
            Self::InvalidPort => {
                formatter.write_str("management origin port must be in 1..=65535")
            }
            Self::IpLiteral => formatter.write_str(
                "management origin must be a DNS hostname, not an IP literal",
            ),
            Self::MultipleTrailingDots => {
                formatter.write_str("management origin must not end with multiple dots")
            }
            Self::InvalidHostname(error) => write!(formatter, "invalid management host: {error}"),
            Self::UnsupportedHostShape => formatter.write_str(
                "management host must have the form `cloud.<suffix>` where `<suffix>` has at least two DNS labels",
            ),
        }
    }
}

impl std::error::Error for ManagementOriginError {}

/// Error resolving a [`ManagementOrigin`] from `--cloud` and `RUNEWARP_CLOUD`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagementOriginResolveError {
    InvalidFlag(ManagementOriginError),
    InvalidEnv(ManagementOriginError),
    NonUtf8Env,
}

impl fmt::Display for ManagementOriginResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFlag(error) => write!(formatter, "invalid --cloud value: {error}"),
            Self::InvalidEnv(error) => {
                write!(formatter, "invalid {RUNEWARP_CLOUD_ENV} value: {error}")
            }
            Self::NonUtf8Env => write!(
                formatter,
                "environment variable {RUNEWARP_CLOUD_ENV} is not valid UTF-8"
            ),
        }
    }
}

impl std::error::Error for ManagementOriginResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidFlag(error) | Self::InvalidEnv(error) => Some(error),
            Self::NonUtf8Env => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_MANAGEMENT_HOST, DEFAULT_MANAGEMENT_PORT, ManagementOrigin, ManagementOriginError,
    };
    use crate::ControlAddress;

    #[test]
    fn default_origin_is_cloud_runewarp_com_on_443() {
        let origin = ManagementOrigin::default();
        assert_eq!(origin.host(), DEFAULT_MANAGEMENT_HOST);
        assert_eq!(origin.port(), DEFAULT_MANAGEMENT_PORT);
        assert_eq!(origin.authority(), "cloud.runewarp.com");
        assert_eq!(origin.https_origin(), "https://cloud.runewarp.com");
        assert_eq!(
            origin.metadata_url(),
            "https://cloud.runewarp.com/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            origin.expected_control_address(),
            &ControlAddress::parse("control.runewarp.com").unwrap()
        );
    }

    #[test]
    fn parses_valid_management_origins_and_derives_paired_control() {
        let with_port = ManagementOrigin::parse("Cloud.Sub.Example.Test.:8443").unwrap();
        assert_eq!(with_port.host(), "cloud.sub.example.test");
        assert_eq!(with_port.port(), 8443);
        assert_eq!(with_port.authority(), "cloud.sub.example.test:8443");
        assert_eq!(
            with_port.https_origin(),
            "https://cloud.sub.example.test:8443"
        );
        assert_eq!(
            with_port.expected_control_address(),
            &ControlAddress::parse("control.sub.example.test:8443").unwrap()
        );

        let explicit_443 = ManagementOrigin::parse("cloud.example.test:443").unwrap();
        assert_eq!(explicit_443.port(), 443);
        assert_eq!(explicit_443.authority(), "cloud.example.test");
        assert_eq!(explicit_443.https_origin(), "https://cloud.example.test");
        assert_eq!(
            explicit_443.expected_control_address(),
            &ControlAddress::parse("control.example.test").unwrap()
        );
    }

    #[test]
    fn resolve_prefers_flag_over_env_and_treats_empty_env_as_unset() {
        let from_flag =
            ManagementOrigin::resolve(Some("cloud.flag.test:9443"), Some("cloud.env.test"))
                .unwrap();
        assert_eq!(from_flag.authority(), "cloud.flag.test:9443");

        let from_env = ManagementOrigin::resolve(None, Some("cloud.env.test")).unwrap();
        assert_eq!(from_env.authority(), "cloud.env.test");

        let empty_env = ManagementOrigin::resolve(None, Some("")).unwrap();
        assert_eq!(empty_env, ManagementOrigin::default());

        let empty_flag = ManagementOrigin::resolve(Some(""), Some("cloud.env.test")).unwrap_err();
        assert_eq!(empty_flag, ManagementOriginError::Empty);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_os_prefers_flag_over_non_utf8_env_and_rejects_non_utf8_env_alone() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_env = OsString::from_vec(vec![0xff, 0xfe]);
        let resolved =
            ManagementOrigin::resolve_os(Some("cloud.flag.test:8443"), Some(bad_env.clone()))
                .unwrap();
        assert_eq!(resolved.authority(), "cloud.flag.test:8443");

        let err = ManagementOrigin::resolve_os(None, Some(bad_env)).unwrap_err();
        assert_eq!(err, super::ManagementOriginResolveError::NonUtf8Env);
        assert!(err.to_string().contains("RUNEWARP_CLOUD"));
    }

    #[test]
    fn rejects_malformed_overrides_before_normalization() {
        let cases = [
            ("", ManagementOriginError::Empty),
            (" cloud.example.test", ManagementOriginError::Whitespace),
            ("cloud.example.test ", ManagementOriginError::Whitespace),
            ("cloud.example.test\t", ManagementOriginError::Whitespace),
            ("https://cloud.example.test", ManagementOriginError::Scheme),
            ("http://cloud.example.test", ManagementOriginError::Scheme),
            ("user@cloud.example.test", ManagementOriginError::Userinfo),
            (
                "user:pass@cloud.example.test",
                ManagementOriginError::Userinfo,
            ),
            ("cloud.example.test/", ManagementOriginError::Path),
            ("cloud.example.test/oauth", ManagementOriginError::Path),
            ("cloud.example.test?a=1", ManagementOriginError::Query),
            ("cloud.example.test#frag", ManagementOriginError::Fragment),
            (":443", ManagementOriginError::MissingHost),
            (".", ManagementOriginError::MissingHost),
            (".:443", ManagementOriginError::MissingHost),
            (
                "cloud.example.test..",
                ManagementOriginError::MultipleTrailingDots,
            ),
            (
                "cloud.example.test...:8443",
                ManagementOriginError::MultipleTrailingDots,
            ),
            ("cloud.example.test:0", ManagementOriginError::InvalidPort),
            ("cloud.example.test:abc", ManagementOriginError::InvalidPort),
            (
                "cloud.example.test:+443",
                ManagementOriginError::InvalidPort,
            ),
            (
                "cloud.example.test:70000",
                ManagementOriginError::InvalidPort,
            ),
            ("cloud.example.test:", ManagementOriginError::InvalidPort),
            ("127.0.0.1", ManagementOriginError::IpLiteral),
            ("127.0.0.1:443", ManagementOriginError::IpLiteral),
            ("[::1]", ManagementOriginError::IpLiteral),
            ("[::1]:443", ManagementOriginError::IpLiteral),
            ("::1", ManagementOriginError::IpLiteral),
            ("cloud.com", ManagementOriginError::UnsupportedHostShape),
            ("cloud", ManagementOriginError::UnsupportedHostShape),
            ("localhost", ManagementOriginError::UnsupportedHostShape),
            (
                "api.runewarp.com",
                ManagementOriginError::UnsupportedHostShape,
            ),
            (
                "control.runewarp.com",
                ManagementOriginError::UnsupportedHostShape,
            ),
            (
                "mycloud.runewarp.com",
                ManagementOriginError::UnsupportedHostShape,
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(
                ManagementOrigin::parse(input).unwrap_err(),
                expected,
                "input: {input:?}"
            );
        }
    }
}
