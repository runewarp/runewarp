//! Pure HTTP-request-to-redirect decision, free of sockets and Authorization state.

use http::{Method, Request, StatusCode, header};

use crate::{PublicHostname, RelayHostname};

/// What one parsed plaintext HTTP request receives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    /// `308 Permanent Redirect` to this `Location`.
    Redirect(String),
    /// `421 Misdirected Request`: a valid hostname absent from the current snapshot.
    Misdirected,
    /// `421 Misdirected Request`: the Visitor source IP is outside the winning Tunnel's
    /// `visitor-networks` allowlist. Byte-identical to [`Decision::Misdirected`]; only the metric
    /// differs.
    SourceNotAllowed,
    /// `421 Misdirected Request` for a hostname whose Tunnel opted out of redirects. On the
    /// wire it is the same answer as [`Decision::Misdirected`]; only the metric differs.
    Disabled,
    /// `400 Bad Request`: the Host, method or request target is unusable.
    BadRequest,
    /// `503 Service Unavailable`: a Managed Relay has not completed its first apply.
    NotReady,
}

impl Decision {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Redirect(_) => StatusCode::PERMANENT_REDIRECT,
            Self::Misdirected | Self::SourceNotAllowed | Self::Disabled => {
                StatusCode::MISDIRECTED_REQUEST
            }
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::NotReady => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// A request that names one canonical Public hostname and an origin-form path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedirectRequest {
    pub(crate) hostname: PublicHostname,
    /// Raw path and query bytes, always starting with `/`.
    pub(crate) path_and_query: String,
}

/// What the current Authorization snapshot says about one Public hostname for one canonical
/// Visitor source IP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostnameRedirect {
    /// No Tunnel authorizes the hostname.
    Unknown,
    /// The authorizing Tunnel's `visitor-networks` list refuses the Visitor source IP.
    SourceNotAllowed,
    /// The authorizing Tunnel allows the source and has `http-redirect` on.
    Enabled,
    /// The authorizing Tunnel allows the source and has `http-redirect` off.
    Disabled,
}

/// Decide one request. `lookup` is consulted at most once, and only for a request that parsed,
/// arrived while `ready` and does not name the Relay hostname.
pub(crate) fn decide<B>(
    request: &Request<B>,
    relay_hostname: &RelayHostname,
    https_port: u16,
    ready: bool,
    lookup: impl FnOnce(&PublicHostname) -> HostnameRedirect,
) -> Decision {
    let Some(request) = parse_request(request) else {
        return Decision::BadRequest;
    };
    if !ready {
        return Decision::NotReady;
    }
    if request.hostname.as_str() == relay_hostname.as_str() {
        return Decision::Misdirected;
    }
    match lookup(&request.hostname) {
        HostnameRedirect::Unknown => Decision::Misdirected,
        HostnameRedirect::SourceNotAllowed => Decision::SourceNotAllowed,
        HostnameRedirect::Disabled => Decision::Disabled,
        HostnameRedirect::Enabled => Decision::Redirect(location(&request, https_port)),
    }
}

/// Validate Host, method and target. `None` means `400 Bad Request`.
pub(crate) fn parse_request<B>(request: &Request<B>) -> Option<RedirectRequest> {
    if request.method() == Method::CONNECT {
        return None;
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = hosts.next()?;
    if hosts.next().is_some() {
        return None;
    }
    let hostname = normalize_authority(host.to_str().ok()?)?;

    let uri = request.uri();
    match (uri.scheme(), uri.authority()) {
        // Origin form.
        (None, None) => {}
        // Absolute form must be `http` and name the same hostname as Host.
        (Some(scheme), Some(authority)) => {
            if scheme != &http::uri::Scheme::HTTP
                || normalize_authority(authority.as_str())? != hostname
            {
                return None;
            }
        }
        // Authority form outside CONNECT, or a scheme without an authority.
        _ => return None,
    }
    let path_and_query = uri.path_and_query().map_or("/", |value| value.as_str());
    // `*` (asterisk form) and anything not rooted at `/` cannot become a Location path.
    if !path_and_query.starts_with('/')
        || !path_and_query.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(RedirectRequest {
        hostname,
        path_and_query: path_and_query.to_owned(),
    })
}

/// Strip an optional valid `:port`, then normalize and check the hostname's syntax; a single
/// label passes so a single-label Relay hostname is still recognized.
/// IP literals, wildcards, userinfo and non-ASCII names fail validation.
fn normalize_authority(value: &str) -> Option<PublicHostname> {
    let host = match value.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty()
                || port.len() > 5
                || !port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().map_or(true, |port| port == 0)
            {
                return None;
            }
            host
        }
        None => value,
    };
    PublicHostname::from_visitor(host).ok()
}

/// `https://<canonical-hostname>[:<port>]<path-and-query>`, omitting `:443`.
pub(crate) fn location(request: &RedirectRequest, https_port: u16) -> String {
    if https_port == 443 {
        format!("https://{}{}", request.hostname, request.path_and_query)
    } else {
        format!(
            "https://{}:{https_port}{}",
            request.hostname, request.path_and_query
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay() -> RelayHostname {
        RelayHostname::try_from("relay.example.test").expect("literal hostname")
    }

    fn request(method: &str, target: &str, hosts: &[&str]) -> Request<()> {
        let mut builder = Request::builder().method(method).uri(target);
        for host in hosts {
            builder = builder.header(header::HOST, *host);
        }
        builder.body(()).expect("valid test request")
    }

    fn decide_authorized(request: &Request<()>, port: u16) -> Decision {
        decide(request, &relay(), port, true, |hostname| {
            if hostname.as_str() == "app.example.test" {
                HostnameRedirect::Enabled
            } else {
                HostnameRedirect::Unknown
            }
        })
    }

    #[test]
    fn redirects_every_standard_method_to_https_with_raw_path_and_query() {
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            assert_eq!(
                decide_authorized(
                    &request(method, "/a%2Fb/../c?q=%20x&y", &["app.example.test"]),
                    443
                ),
                Decision::Redirect("https://app.example.test/a%2Fb/../c?q=%20x&y".to_owned()),
                "{method}"
            );
        }
    }

    #[test]
    fn host_is_normalized_and_its_port_is_never_reflected() {
        for host in [
            "APP.Example.Test",
            "app.example.test.",
            "app.example.test:80",
            "App.Example.Test.:8080",
        ] {
            assert_eq!(
                decide_authorized(&request("GET", "/", &[host]), 443),
                Decision::Redirect("https://app.example.test/".to_owned()),
                "{host}"
            );
        }
    }

    #[test]
    fn configured_https_port_appears_unless_it_is_443() {
        assert_eq!(
            decide_authorized(&request("GET", "/x", &["app.example.test"]), 8443),
            Decision::Redirect("https://app.example.test:8443/x".to_owned())
        );
    }

    #[test]
    fn double_slash_paths_stay_anchored_under_the_canonical_host() {
        assert_eq!(
            decide_authorized(
                &request("GET", "//evil.example/x", &["app.example.test"]),
                443
            ),
            Decision::Redirect("https://app.example.test//evil.example/x".to_owned())
        );
    }

    #[test]
    fn absolute_form_must_be_http_and_match_host() {
        assert_eq!(
            decide_authorized(
                &request(
                    "GET",
                    "http://APP.example.test:80/p?q",
                    &["app.example.test"]
                ),
                443
            ),
            Decision::Redirect("https://app.example.test/p?q".to_owned())
        );
        assert_eq!(
            decide_authorized(
                &request("GET", "http://app.example.test", &["app.example.test"]),
                443
            ),
            Decision::Redirect("https://app.example.test/".to_owned())
        );
        for target in [
            "http://other.example.test/",
            "https://app.example.test/",
            "http://user@app.example.test/",
        ] {
            assert_eq!(
                decide_authorized(&request("GET", target, &["app.example.test"]), 443),
                Decision::BadRequest,
                "{target}"
            );
        }
    }

    #[test]
    fn rejects_unusable_hosts() {
        for hosts in [
            &[][..],
            &["app.example.test", "app.example.test"][..],
            &["127.0.0.1"][..],
            &["[::1]:80"][..],
            &["*.example.test"][..],
            &["app.example.test:"][..],
            &["app.example.test:http"][..],
            &["app.example.test:65536"][..],
            &["app.example.test:0"][..],
            &["app.example.test:000080"][..],
            &["app_example.test"][..],
            &[""][..],
        ] {
            assert_eq!(
                decide_authorized(&request("GET", "/", hosts), 443),
                Decision::BadRequest,
                "{hosts:?}"
            );
        }
        let non_ascii = Request::builder()
            .uri("/")
            .header(
                header::HOST,
                http::HeaderValue::from_bytes("bücher.example.test".as_bytes())
                    .expect("opaque header bytes"),
            )
            .body(())
            .expect("valid test request");
        assert_eq!(decide_authorized(&non_ascii, 443), Decision::BadRequest);
    }

    #[test]
    fn rejects_connect_asterisk_and_authority_form_targets() {
        assert_eq!(
            decide_authorized(
                &request("CONNECT", "app.example.test:443", &["app.example.test"]),
                443
            ),
            Decision::BadRequest
        );
        assert_eq!(
            decide_authorized(&request("OPTIONS", "*", &["app.example.test"]), 443),
            Decision::BadRequest
        );
        assert_eq!(
            decide_authorized(
                &request("GET", "app.example.test:80", &["app.example.test"]),
                443
            ),
            Decision::BadRequest
        );
    }

    #[test]
    fn single_label_relay_and_unknown_hostnames_are_misdirected() {
        let relay = RelayHostname::try_from("localhost").expect("literal hostname");
        for host in ["localhost", "localhost:8080", "app"] {
            assert_eq!(
                decide(&request("GET", "/", &[host]), &relay, 443, true, |_| {
                    HostnameRedirect::Unknown
                }),
                Decision::Misdirected,
                "{host}"
            );
        }
    }

    #[test]
    fn unknown_and_relay_hostnames_are_misdirected() {
        for host in ["other.example.test", "relay.example.test"] {
            assert_eq!(
                decide(
                    &request("GET", "/", &[host]),
                    &relay(),
                    443,
                    true,
                    |hostname| if hostname.as_str() == "other.example.test" {
                        HostnameRedirect::Unknown
                    } else {
                        HostnameRedirect::Enabled
                    }
                ),
                Decision::Misdirected,
                "{host}"
            );
        }
    }

    #[test]
    fn not_ready_answers_503_without_consulting_authorization() {
        let decision = decide(
            &request("GET", "/", &["app.example.test"]),
            &relay(),
            443,
            false,
            |_| panic!("authorization must not be consulted before first apply"),
        );
        assert_eq!(decision, Decision::NotReady);
        assert_eq!(decision.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn bad_requests_win_over_readiness() {
        assert_eq!(
            decide(&request("GET", "/", &[]), &relay(), 443, false, |_| {
                HostnameRedirect::Enabled
            }),
            Decision::BadRequest
        );
    }

    #[test]
    fn opted_out_hostnames_get_misdirected_status_as_their_own_decision() {
        let decision = decide(
            &request("GET", "/x", &["app.example.test"]),
            &relay(),
            443,
            true,
            |_| HostnameRedirect::Disabled,
        );
        assert_eq!(decision, Decision::Disabled);
        assert_eq!(decision.status(), StatusCode::MISDIRECTED_REQUEST);
    }

    #[test]
    fn opted_out_hostnames_keep_bad_request_and_readiness_precedence() {
        assert_eq!(
            decide(&request("GET", "/", &[]), &relay(), 443, true, |_| {
                HostnameRedirect::Disabled
            }),
            Decision::BadRequest
        );
        assert_eq!(
            decide(
                &request("GET", "/", &["app.example.test"]),
                &relay(),
                443,
                false,
                |_| HostnameRedirect::Disabled
            ),
            Decision::NotReady
        );
    }

    #[test]
    fn the_relay_hostname_is_misdirected_even_if_a_lookup_would_redirect() {
        assert_eq!(
            decide(
                &request("GET", "/", &["relay.example.test"]),
                &relay(),
                443,
                true,
                |_| HostnameRedirect::Enabled
            ),
            Decision::Misdirected
        );
    }
}
