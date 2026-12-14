//! Startup sizing for the sockets Visitors and peers hold.

/// How many sockets each of an Endpoint's two owners may hold: its Visitor streams, and its
/// Forwards with its peer Services. Neither takes the other's half, and a reload can add either.
#[cfg(any(unix, test))]
pub(crate) fn endpoint_capacity(configured: usize, nofile: u64, reserve: u64) -> usize {
    configured.min(usize::try_from(nofile.saturating_sub(reserve) / 2).unwrap_or(usize::MAX))
}

/// Relay socket owners sized against the fd limit. Pending ClientHellos, pending opens, active
/// proxies and HTTP redirect connections each retain a distinct TCP socket. A disabled redirect
/// listener configures zero, which leaves the other three exactly as they were without it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RelaySockets {
    pub(crate) pending_visitors: usize,
    pub(crate) pending_stream_opens: usize,
    pub(crate) active_routed_streams: usize,
    pub(crate) http_redirect_connections: usize,
}

#[cfg(any(unix, test))]
impl RelaySockets {
    fn to_array(self) -> [usize; 4] {
        [
            self.pending_visitors,
            self.pending_stream_opens,
            self.active_routed_streams,
            self.http_redirect_connections,
        ]
    }

    fn from_array(
        [
            pending_visitors,
            pending_stream_opens,
            active_routed_streams,
            http_redirect_connections,
        ]: [usize; 4],
    ) -> Self {
        Self {
            pending_visitors,
            pending_stream_opens,
            active_routed_streams,
            http_redirect_connections,
        }
    }
}

#[cfg(any(unix, test))]
pub(crate) fn relay_capacity(configured: RelaySockets, nofile: u64, reserve: u64) -> RelaySockets {
    let available = u128::from(nofile.saturating_sub(reserve));
    let configured = configured.to_array();
    let total = configured.into_iter().map(|v| v as u128).sum::<u128>();
    if total <= available {
        return RelaySockets::from_array(configured);
    }
    let mut result = configured.map(|v| ((v as u128 * available) / total) as usize);
    // Give integer-rounding leftovers to active proxies first, never above configured limits.
    let mut remaining = available - result.into_iter().map(|v| v as u128).sum::<u128>();
    for index in [2, 0, 1, 3] {
        let extra = remaining.min((configured[index] - result[index]) as u128) as usize;
        result[index] += extra;
        remaining -= extra as u128;
    }
    RelaySockets::from_array(result)
}

/// Fixed descriptor headroom for runtime polling, QUIC, configuration/certificates, logs and ACME.
/// Endpoint startup additionally reserves one UDP endpoint per configured address, or the Managed
/// snapshot address cap. This sizes Visitor and peer sockets, not arbitrary files opened by library callers.
#[cfg(unix)]
const FD_RESERVE: u64 = 512;

/// The fixed reserve plus one listening socket per HTTP redirect listener.
#[cfg(any(unix, test))]
fn relay_reserve(base: u64, http_redirect_listeners: usize) -> u64 {
    base.saturating_add(http_redirect_listeners as u64)
}

#[cfg(any(unix, test))]
fn apply_endpoint(
    configured: usize,
    nofile: Nofile,
    reserve: u64,
    warn: impl FnOnce(String),
) -> usize {
    let mut clamp = None;
    let effective = nofile.soft.map_or(configured, |nofile| {
        let effective = endpoint_capacity(configured, nofile, reserve);
        if effective != configured {
            clamp = Some(format!(
                "RLIMIT_NOFILE={nofile} reserve={reserve}: max-visitor-streams configured={configured} effective={effective}; raise the hard fd limit with systemd LimitNOFILE or container --ulimit nofile and restart"
            ));
        }
        effective
    });
    if let Some(message) = startup_warning(clamp, nofile.raise_failure) {
        warn(message);
    }
    effective
}

#[cfg(any(unix, test))]
fn apply_relay(
    configured: RelaySockets,
    nofile: Nofile,
    reserve: u64,
    warn: impl FnOnce(String),
) -> RelaySockets {
    let mut clamp = None;
    let effective = nofile.soft.map_or(configured, |nofile| {
        let effective = relay_capacity(configured, nofile, reserve);
        if effective != configured {
            clamp = Some(format!(
                "RLIMIT_NOFILE={nofile} reserve={reserve}: pending-visitors/pending-stream-opens/active-routed-streams/http-redirect-connections configured={:?} effective={:?}; raise the hard fd limit with systemd LimitNOFILE or container --ulimit nofile and restart",
                configured.to_array(),
                effective.to_array()
            ));
        }
        effective
    });
    if let Some(message) = startup_warning(clamp, nofile.raise_failure) {
        warn(message);
    }
    effective
}

/// Folds a clamp warning and an `RLIMIT_NOFILE` raise failure into one startup warning.
#[cfg(any(unix, test))]
fn startup_warning(clamp: Option<String>, raise_failure: Option<String>) -> Option<String> {
    match (clamp, raise_failure) {
        (Some(clamp), Some(raise_failure)) => Some(format!("{clamp}; {raise_failure}")),
        (clamp, raise_failure) => clamp.or(raise_failure),
    }
}

/// Soft `RLIMIT_NOFILE` after the startup raise. `soft` is `None` when the limit is unreadable.
#[cfg(any(unix, test))]
struct Nofile {
    soft: Option<u64>,
    raise_failure: Option<String>,
}

#[cfg(unix)]
fn raise_nofile() -> Nofile {
    // The safe crate also respects macOS kern.maxfilesperproc when hard is RLIM_INFINITY.
    match rlimit::increase_nofile_limit(u64::MAX) {
        Ok(soft) => Nofile {
            soft: Some(soft),
            raise_failure: None,
        },
        Err(error) => Nofile {
            soft: rlimit::Resource::NOFILE.get().ok().map(|(soft, _)| soft),
            raise_failure: Some(format!(
                "could not raise RLIMIT_NOFILE to the hard limit: {error}; check systemd LimitNOFILE or container --ulimit nofile"
            )),
        },
    }
}

pub(crate) fn endpoint(config: &crate::EndpointConfig) -> usize {
    #[cfg(unix)]
    {
        let addresses = if config.admission == crate::EndpointAdmission::Managed {
            crate::ManagedSessionLimits::default().max_relay_addresses
        } else {
            config.relay_addresses.len()
        };
        let reserve = FD_RESERVE.saturating_add(addresses as u64);
        apply_endpoint(
            config.max_visitor_streams,
            raise_nofile(),
            reserve,
            |message| crate::runtime_log::warning("endpoint", &message),
        )
    }
    #[cfg(not(unix))]
    {
        config.max_visitor_streams
    }
}

/// Fit Relay socket owners to the fd limit. `http_redirect_listeners` sockets join the reserve.
pub(crate) fn relay(configured: RelaySockets, http_redirect_listeners: usize) -> RelaySockets {
    #[cfg(unix)]
    {
        let reserve = relay_reserve(FD_RESERVE, http_redirect_listeners);
        apply_relay(configured, raise_nofile(), reserve, |message| {
            crate::runtime_log::warning("relay", &message)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = http_redirect_listeners;
        configured
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raised(soft: u64) -> Nofile {
        Nofile {
            soft: Some(soft),
            raise_failure: None,
        }
    }

    /// Tabular form for arithmetic cases: owners in `RelaySockets` field order.
    fn fit(configured: [usize; 4], nofile: u64, reserve: u64) -> [usize; 4] {
        relay_capacity(RelaySockets::from_array(configured), nofile, reserve).to_array()
    }

    #[test]
    fn endpoint_clamps_even_below_idle_credit_and_reserve() {
        assert_eq!(endpoint_capacity(16_384, 1_024, 512), 256);
        assert_eq!(endpoint_capacity(256, 600, 512), 44);
        assert_eq!(endpoint_capacity(256, 512, 512), 0);
        assert_eq!(endpoint_capacity(256, 1, 512), 0);
        assert_eq!(endpoint_capacity(256, u64::MAX, 512), 256);
    }

    #[test]
    fn relay_clamps_all_socket_owners_without_overflow_or_raising_limits() {
        assert_eq!(fit([10, 20, 30, 0], 542, 512), [5, 10, 15, 0]);
        assert_eq!(fit([4096, 4096, 65536, 0], 512, 512), [0, 0, 0, 0]);
        assert_eq!(fit([4096, 4096, 65536, 0], 1, 512), [0, 0, 0, 0]);
        for nofile in [0, 1, 513, 514, 515, 1024, u64::MAX] {
            let result = fit([usize::MAX; 4], nofile, 512);
            assert!(
                result.into_iter().map(|v| v as u128).sum::<u128>()
                    <= u128::from(nofile.saturating_sub(512))
            );
        }
        assert_eq!(fit([0, 0, 0, 0], u64::MAX, 512), [0, 0, 0, 0]);
        assert_eq!(fit([10, 20, 30, 0], u64::MAX, 512), [10, 20, 30, 0]);
    }

    #[test]
    fn clamped_startup_warns_once_for_all_relay_capacities() {
        let mut warnings = Vec::new();
        let result = apply_relay(
            RelaySockets::from_array([4096, 4096, 65536, 0]),
            raised(1024),
            512,
            |message| warnings.push(message),
        );
        assert!(result.to_array().into_iter().sum::<usize>() <= 512);
        assert_eq!(warnings.len(), 1);
        let warning = &warnings[0];
        for value in [
            "1024",
            "512",
            "4096",
            "65536",
            "hard",
            "LimitNOFILE",
            "ulimit",
        ] {
            assert!(warning.contains(value), "{warning}");
        }
        warnings.clear();
        assert_eq!(
            apply_endpoint(512, raised(1_536), 512, |message| warnings.push(message)),
            512
        );
        assert!(warnings.is_empty());
        assert_eq!(
            apply_endpoint(256, raised(600), 512, |message| warnings.push(message)),
            44
        );
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn disabled_http_redirects_leave_tls_capacity_unchanged() {
        // Hand-computed from the three-owner arithmetic: leftovers go to active proxies.
        assert_eq!(fit([4096, 4096, 65536, 0], 1024, 512), [28, 28, 456, 0]);
        assert_eq!(
            fit([4096, 4096, 65536, 0], 10_000, 512),
            [527, 527, 8434, 0]
        );
    }

    #[test]
    fn http_redirects_fit_by_default_and_clamp_proportionally_when_tight() {
        assert_eq!(
            fit([4096, 4096, 65536, 256], 74_240 + 256 + 8, 512 + 8),
            [4096, 4096, 65536, 256]
        );
        assert_eq!(fit([10, 20, 30, 40], 562, 512), [5, 10, 15, 20]);
        let tight = fit([4096, 4096, 65536, 256], 1024, 520);
        assert!(tight.iter().sum::<usize>() <= 504);
        assert!(tight[3] > 0 && tight[3] < 256, "{tight:?}");
        assert_eq!(fit([1, 1, 1, 1], 512, 512), [0, 0, 0, 0]);
    }

    #[test]
    fn redirect_listeners_join_the_relay_reserve() {
        let mut warnings = Vec::new();
        let result = apply_relay(
            RelaySockets::from_array([10, 20, 30, 40]),
            raised(570),
            relay_reserve(512, 8),
            |message| warnings.push(message),
        );
        assert_eq!(
            result,
            RelaySockets {
                pending_visitors: 5,
                pending_stream_opens: 10,
                active_routed_streams: 15,
                http_redirect_connections: 20,
            }
        );
        assert!(
            warnings[0].contains("http-redirect-connections"),
            "{}",
            warnings[0]
        );
    }

    #[test]
    fn startup_warns_once_with_clamp_and_raise_failure() {
        let failed = |soft| Nofile {
            soft,
            raise_failure: Some("could not raise RLIMIT_NOFILE: denied".into()),
        };
        let mut warnings = Vec::new();
        assert_eq!(
            apply_endpoint(256, failed(Some(600)), 512, |message| warnings
                .push(message)),
            44
        );
        let relay = apply_relay(
            RelaySockets::from_array([10, 20, 30, 0]),
            failed(Some(542)),
            512,
            |message| warnings.push(message),
        );
        assert_eq!(relay.to_array(), [5, 10, 15, 0]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        for warning in &warnings {
            assert!(warning.contains("effective="), "{warning}");
            assert!(
                warning.contains("could not raise RLIMIT_NOFILE: denied"),
                "{warning}"
            );
        }

        // Without a clamp, or without a readable limit, the raise failure is the one warning.
        for soft in [Some(u64::MAX), None] {
            warnings.clear();
            assert_eq!(
                apply_endpoint(256, failed(soft), 512, |message| warnings.push(message)),
                256
            );
            apply_relay(RelaySockets::default(), failed(soft), 512, |message| {
                warnings.push(message)
            });
            assert_eq!(
                warnings, ["could not raise RLIMIT_NOFILE: denied"; 2],
                "{soft:?}"
            );
        }
    }

    #[test]
    fn endpoint_fit_keeps_a_smaller_configured_budget() {
        assert_eq!(endpoint_capacity(256, 10_000, 512), 256);
        assert_eq!(endpoint_capacity(16_384, 33_280, 512), 16_384);
    }

    #[test]
    fn visitor_and_peer_sockets_fit_the_fd_limit_together() {
        for nofile in [0, 512, 513, 514, 1_024, 4_096, 33_279, 33_280, u64::MAX] {
            let each = endpoint_capacity(16_384, nofile, 512) as u64;
            assert!(2 * each <= nofile.saturating_sub(512), "{nofile}: {each}");
        }
    }
}
