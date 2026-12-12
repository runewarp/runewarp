//! Startup sizing for Visitor-owned sockets.

/// Endpoint socket owners sized against the fd limit. A Visitor stream retains one backend TCP
/// socket and a Visitor association one backend UDP socket. `visitor_associations` is zero when
/// no Service takes Visitor QUIC, which leaves every descriptor to streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EndpointSockets {
    pub(crate) visitor_streams: usize,
    pub(crate) visitor_associations: usize,
}

#[cfg(any(unix, test))]
fn endpoint_capacity(configured: EndpointSockets, nofile: u64, reserve: u64) -> EndpointSockets {
    let [visitor_streams, visitor_associations] = fit_descriptors(
        [configured.visitor_streams, configured.visitor_associations],
        [0, 1],
        nofile.saturating_sub(reserve),
    );
    EndpointSockets {
        visitor_streams,
        visitor_associations,
    }
}

/// Scales `configured` down in proportion until it fits `available` descriptors. Owners listed
/// first in `leftovers` get what integer rounding leaves, never above their configured limit.
#[cfg(any(unix, test))]
fn fit_descriptors<const N: usize>(
    configured: [usize; N],
    leftovers: [usize; N],
    available: u64,
) -> [usize; N] {
    let available = u128::from(available);
    let total = configured.into_iter().map(|v| v as u128).sum::<u128>();
    if total <= available {
        return configured;
    }
    let mut result = configured.map(|v| ((v as u128 * available) / total) as usize);
    let mut remaining = available - result.into_iter().map(|v| v as u128).sum::<u128>();
    for index in leftovers {
        let extra = remaining.min((configured[index] - result[index]) as u128) as usize;
        result[index] += extra;
        remaining -= extra as u128;
    }
    result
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
    // Active proxies get the rounding leftovers first.
    RelaySockets::from_array(fit_descriptors(
        configured.to_array(),
        [2, 0, 1, 3],
        nofile.saturating_sub(reserve),
    ))
}

/// Fixed descriptor headroom for runtime polling, QUIC, configuration/certificates, logs and ACME.
/// Endpoint startup additionally reserves one UDP endpoint per configured address, or the Managed
/// snapshot address cap. This sizes Visitor sockets, not arbitrary files opened by library callers.
#[cfg(unix)]
const FD_RESERVE: u64 = 512;

/// The fixed reserve plus one listening socket per HTTP redirect listener.
#[cfg(any(unix, test))]
fn relay_reserve(base: u64, http_redirect_listeners: usize) -> u64 {
    base.saturating_add(http_redirect_listeners as u64)
}

#[cfg(any(unix, test))]
fn apply_endpoint(
    configured: EndpointSockets,
    nofile: Nofile,
    reserve: u64,
    warn: impl FnOnce(String),
) -> EndpointSockets {
    let mut clamp = None;
    let effective = nofile.soft.map_or(configured, |nofile| {
        let effective = endpoint_capacity(configured, nofile, reserve);
        if effective != configured {
            let associations = if configured.visitor_associations == 0 {
                String::new()
            } else {
                format!(
                    ", visitor-associations configured={} effective={}",
                    configured.visitor_associations, effective.visitor_associations
                )
            };
            clamp = Some(format!(
                "RLIMIT_NOFILE={nofile} reserve={reserve}: max-visitor-streams configured={} effective={}{associations}; raise the hard fd limit with systemd LimitNOFILE or container --ulimit nofile and restart",
                configured.visitor_streams, effective.visitor_streams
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

/// Fit the configured Visitor streams, and `visitor_associations` when a Service takes Visitor
/// QUIC, to the fd limit.
pub(crate) fn endpoint(
    config: &crate::EndpointConfig,
    visitor_associations: usize,
) -> EndpointSockets {
    let configured = EndpointSockets {
        visitor_streams: config.max_visitor_streams,
        visitor_associations,
    };
    #[cfg(unix)]
    {
        let addresses = if config.admission == crate::EndpointAdmission::Managed {
            crate::ManagedSessionLimits::default().max_relay_addresses
        } else {
            config.relay_addresses.len()
        };
        let reserve = FD_RESERVE.saturating_add(addresses as u64);
        apply_endpoint(configured, raise_nofile(), reserve, |message| {
            crate::runtime_log::warning("endpoint", &message)
        })
    }
    #[cfg(not(unix))]
    {
        configured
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

    /// An Endpoint without Visitor QUIC.
    fn streams(visitor_streams: usize) -> EndpointSockets {
        EndpointSockets {
            visitor_streams,
            visitor_associations: 0,
        }
    }

    /// Tabular form for arithmetic cases: owners in `RelaySockets` field order.
    fn fit(configured: [usize; 4], nofile: u64, reserve: u64) -> [usize; 4] {
        relay_capacity(RelaySockets::from_array(configured), nofile, reserve).to_array()
    }

    #[test]
    fn endpoint_clamps_even_below_idle_credit_and_reserve() {
        assert_eq!(endpoint_capacity(streams(16_384), 1_024, 512), streams(512));
        assert_eq!(endpoint_capacity(streams(256), 600, 512), streams(88));
        assert_eq!(endpoint_capacity(streams(256), 512, 512), streams(0));
        assert_eq!(endpoint_capacity(streams(256), 1, 512), streams(0));
        assert_eq!(endpoint_capacity(streams(256), u64::MAX, 512), streams(256));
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
            apply_endpoint(streams(512), raised(1024), 512, |message| warnings
                .push(message)),
            streams(512)
        );
        assert!(warnings.is_empty());
        assert_eq!(
            apply_endpoint(streams(256), raised(600), 512, |message| warnings
                .push(message)),
            streams(88)
        );
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn endpoint_splits_tight_descriptors_between_streams_and_associations() {
        let fit = |streams, associations, nofile| {
            let sockets = endpoint_capacity(
                EndpointSockets {
                    visitor_streams: streams,
                    visitor_associations: associations,
                },
                nofile,
                512,
            );
            (sockets.visitor_streams, sockets.visitor_associations)
        };
        assert_eq!(fit(16_384, 16_384, u64::MAX), (16_384, 16_384));
        assert_eq!(fit(16_384, 16_384, 512 + 32_768), (16_384, 16_384));
        assert_eq!(fit(16_384, 16_384, 1_024), (256, 256));
        // Rounding leftovers go to streams.
        assert_eq!(fit(100, 200, 512 + 100), (34, 66));
        assert_eq!(fit(16_384, 16_384, 512), (0, 0));
        // An Endpoint without Visitor QUIC sets nothing aside for it.
        assert_eq!(fit(16_384, 0, 1_024), (512, 0));
    }

    #[test]
    fn a_clamped_association_budget_is_named_only_when_visitor_quic_is_on() {
        let warning = |associations| {
            let mut warnings = Vec::new();
            apply_endpoint(
                EndpointSockets {
                    visitor_streams: 16_384,
                    visitor_associations: associations,
                },
                raised(1024),
                512,
                |message| warnings.push(message),
            );
            assert_eq!(warnings.len(), 1);
            warnings.remove(0)
        };
        assert!(!warning(0).contains("associations"));
        let both = warning(16_384);
        assert!(
            both.contains("visitor-associations configured=16384 effective=256"),
            "{both}"
        );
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
            apply_endpoint(streams(256), failed(Some(600)), 512, |message| warnings
                .push(message)),
            streams(88)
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
                apply_endpoint(streams(256), failed(soft), 512, |message| warnings
                    .push(message)),
                streams(256)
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
        assert_eq!(endpoint_capacity(streams(256), 10_000, 512), streams(256));
        assert_eq!(
            endpoint_capacity(streams(16_384), 16_896, 512),
            streams(16_384)
        );
    }
}
