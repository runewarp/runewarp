//! Startup sizing for Visitor-owned TCP sockets.

#[cfg(any(unix, test))]
pub(crate) fn endpoint_capacity(configured: usize, nofile: u64, reserve: u64) -> usize {
    configured.min(usize::try_from(nofile.saturating_sub(reserve)).unwrap_or(usize::MAX))
}

/// Pending ClientHellos, pending opens, active proxies and HTTP redirect connections each
/// retain a distinct TCP socket. A disabled redirect listener configures zero, which leaves the
/// other three exactly as they were without it.
#[cfg(any(unix, test))]
pub(crate) fn relay_capacity(configured: [usize; 4], nofile: u64, reserve: u64) -> [usize; 4] {
    let available = u128::from(nofile.saturating_sub(reserve));
    let total = configured.into_iter().map(|v| v as u128).sum::<u128>();
    if total <= available {
        return configured;
    }
    let mut result = configured.map(|v| ((v as u128 * available) / total) as usize);
    // Give integer-rounding leftovers to active proxies first, never above configured limits.
    let mut remaining = available - result.into_iter().map(|v| v as u128).sum::<u128>();
    for index in [2, 0, 1, 3] {
        let extra = remaining.min((configured[index] - result[index]) as u128) as usize;
        result[index] += extra;
        remaining -= extra as u128;
    }
    result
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
    configured: usize,
    nofile: Option<u64>,
    reserve: u64,
    mut warn: impl FnMut(String),
) -> usize {
    let Some(nofile) = nofile else {
        return configured;
    };
    let effective = endpoint_capacity(configured, nofile, reserve);
    if effective != configured {
        warn(format!(
            "RLIMIT_NOFILE={nofile} reserve={reserve}: max-visitor-streams configured={configured} effective={effective}; raise the hard fd limit with systemd LimitNOFILE or container --ulimit nofile and restart"
        ));
    }
    effective
}

#[cfg(any(unix, test))]
fn apply_relay(
    configured: [usize; 4],
    nofile: Option<u64>,
    reserve: u64,
    mut warn: impl FnMut(String),
) -> [usize; 4] {
    let Some(nofile) = nofile else {
        return configured;
    };
    let effective = relay_capacity(configured, nofile, reserve);
    if effective != configured {
        warn(format!(
            "RLIMIT_NOFILE={nofile} reserve={reserve}: pending-visitors/pending-stream-opens/active-routed-streams/http-redirect-connections configured={configured:?} effective={effective:?}; raise the hard fd limit with systemd LimitNOFILE or container --ulimit nofile and restart"
        ));
    }
    effective
}

#[cfg(unix)]
fn raise_nofile() -> (Option<u64>, Option<String>) {
    // The safe crate also respects macOS kern.maxfilesperproc when hard is RLIM_INFINITY.
    match rlimit::increase_nofile_limit(u64::MAX) {
        Ok(soft) => (Some(soft), None),
        Err(error) => (
            rlimit::Resource::NOFILE.get().ok().map(|(soft, _)| soft),
            Some(format!(
                "could not raise RLIMIT_NOFILE to the hard limit: {error}; check systemd LimitNOFILE or container --ulimit nofile"
            )),
        ),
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
        let (nofile, problem) = raise_nofile();
        let mut warning = None;
        let effective = apply_endpoint(config.max_visitor_streams, nofile, reserve, |message| {
            warning = Some(message)
        });
        if let Some(message) = warning.or(problem) {
            crate::runtime_log::warning("endpoint", &message);
        }
        effective
    }
    #[cfg(not(unix))]
    {
        config.max_visitor_streams
    }
}

/// Fit Relay socket owners to the fd limit. `http_redirect_listeners` sockets join the reserve.
pub(crate) fn relay(configured: [usize; 4], http_redirect_listeners: usize) -> [usize; 4] {
    #[cfg(unix)]
    {
        let (nofile, problem) = raise_nofile();
        let mut warning = None;
        let reserve = relay_reserve(FD_RESERVE, http_redirect_listeners);
        let effective = apply_relay(configured, nofile, reserve, |message| {
            warning = Some(message)
        });
        if let Some(message) = warning.or(problem) {
            crate::runtime_log::warning("relay", &message);
        }
        effective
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

    #[test]
    fn endpoint_clamps_even_below_idle_credit_and_reserve() {
        assert_eq!(endpoint_capacity(16_384, 1_024, 512), 512);
        assert_eq!(endpoint_capacity(256, 600, 512), 88);
        assert_eq!(endpoint_capacity(256, 512, 512), 0);
        assert_eq!(endpoint_capacity(256, 1, 512), 0);
        assert_eq!(endpoint_capacity(256, u64::MAX, 512), 256);
    }

    #[test]
    fn relay_clamps_all_socket_owners_without_overflow_or_raising_limits() {
        assert_eq!(relay_capacity([10, 20, 30, 0], 542, 512), [5, 10, 15, 0]);
        assert_eq!(
            relay_capacity([4096, 4096, 65536, 0], 512, 512),
            [0, 0, 0, 0]
        );
        assert_eq!(relay_capacity([4096, 4096, 65536, 0], 1, 512), [0, 0, 0, 0]);
        for nofile in [0, 1, 513, 514, 515, 1024, u64::MAX] {
            let result = relay_capacity([usize::MAX; 4], nofile, 512);
            assert!(
                result.into_iter().map(|v| v as u128).sum::<u128>()
                    <= u128::from(nofile.saturating_sub(512))
            );
        }
        assert_eq!(relay_capacity([0, 0, 0, 0], u64::MAX, 512), [0, 0, 0, 0]);
        assert_eq!(
            relay_capacity([10, 20, 30, 0], u64::MAX, 512),
            [10, 20, 30, 0]
        );
    }

    #[test]
    fn clamped_startup_warns_once_for_all_relay_capacities() {
        let mut warnings = Vec::new();
        let result = apply_relay([4096, 4096, 65536, 0], Some(1024), 512, |message| {
            warnings.push(message)
        });
        assert!(result.into_iter().sum::<usize>() <= 512);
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
            apply_endpoint(512, Some(1024), 512, |message| warnings.push(message)),
            512
        );
        assert!(warnings.is_empty());
        assert_eq!(
            apply_endpoint(256, Some(600), 512, |message| warnings.push(message)),
            88
        );
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn relay_fit_counts_pending_opens_as_distinct_socket_owners() {
        assert_eq!(
            relay_capacity([4096, 4096, 65536, 0], 74240, 512),
            [4096, 4096, 65536, 0]
        );
        assert_eq!(relay_capacity([10, 20, 30, 0], 1000, 512), [10, 20, 30, 0]);
    }

    #[test]
    fn disabled_http_redirects_leave_tls_capacity_unchanged() {
        for nofile in [600, 1024, 10_000, 74_240, u64::MAX] {
            let [pending, opens, active, redirects] =
                relay_capacity([4096, 4096, 65536, 0], nofile, 512);
            assert_eq!(redirects, 0);
            let three = relay_capacity_without_redirects([4096, 4096, 65536], nofile, 512);
            assert_eq!([pending, opens, active], three, "nofile={nofile}");
        }
    }

    #[test]
    fn http_redirects_fit_by_default_and_clamp_proportionally_when_tight() {
        assert_eq!(
            relay_capacity([4096, 4096, 65536, 256], 74_240 + 256 + 8, 512 + 8),
            [4096, 4096, 65536, 256]
        );
        assert_eq!(relay_capacity([10, 20, 30, 40], 562, 512), [5, 10, 15, 20]);
        let tight = relay_capacity([4096, 4096, 65536, 256], 1024, 520);
        assert!(tight.iter().sum::<usize>() <= 504);
        assert!(tight[3] > 0 && tight[3] < 256, "{tight:?}");
        assert_eq!(relay_capacity([1, 1, 1, 1], 512, 512), [0, 0, 0, 0]);
    }

    #[test]
    fn redirect_listeners_join_the_relay_reserve() {
        let mut warnings = Vec::new();
        let result = apply_relay(
            [10, 20, 30, 40],
            Some(570),
            relay_reserve(512, 8),
            |message| warnings.push(message),
        );
        assert_eq!(result, [5, 10, 15, 20]);
        assert!(
            warnings[0].contains("http-redirect-connections"),
            "{}",
            warnings[0]
        );
    }

    /// The pre-redirect three-owner arithmetic, kept to prove the disabled case is unchanged.
    fn relay_capacity_without_redirects(
        configured: [usize; 3],
        nofile: u64,
        reserve: u64,
    ) -> [usize; 3] {
        let available = u128::from(nofile.saturating_sub(reserve));
        let total = configured.into_iter().map(|v| v as u128).sum::<u128>();
        if total <= available {
            return configured;
        }
        let mut result = configured.map(|v| ((v as u128 * available) / total) as usize);
        let mut remaining = available - result.into_iter().map(|v| v as u128).sum::<u128>();
        for index in [2, 0, 1] {
            let extra = remaining.min((configured[index] - result[index]) as u128) as usize;
            result[index] += extra;
            remaining -= extra as u128;
        }
        result
    }

    #[test]
    fn endpoint_fit_keeps_a_smaller_configured_budget() {
        assert_eq!(endpoint_capacity(256, 10_000, 512), 256);
        assert_eq!(endpoint_capacity(16_384, 16_896, 512), 16_384);
    }
}
