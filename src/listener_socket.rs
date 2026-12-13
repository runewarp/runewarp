//! Shared TCP and UDP listener socket binding for Runewarp listeners.
//!
//! Every IPv6 listener explicitly sets `IPV6_V6ONLY` so IPv4 and IPv6 wildcard listeners
//! bind cleanly side by side on every OS and a lone IPv6 listener never accepts IPv4-mapped peers.

use std::io;
use std::net::SocketAddr;

use tokio::net::TcpListener;

/// Default TCP listen backlog matching Tokio's `TcpListener::bind`.
pub(crate) const DEFAULT_TCP_BACKLOG: i32 = 128;

/// One Relay listener address together with whether it came from the implicit default.
///
/// Only an implicit default IPv6 entry may be skipped (with a warning) when the host has no
/// usable IPv6. Explicit entries always fail startup on any bind error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListenerBindTarget {
    pub(crate) address: SocketAddr,
    pub(crate) implicit_default: bool,
}

impl ListenerBindTarget {
    pub(crate) fn explicit(address: SocketAddr) -> Self {
        Self {
            address,
            implicit_default: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn implicit_default(address: SocketAddr) -> Self {
        Self {
            address,
            implicit_default: true,
        }
    }
}

/// Returns `true` when `error` indicates the host has no usable IPv6 stack or address
/// (address family unsupported, protocol unsupported, or address unavailable).
pub(crate) fn is_ipv6_unavailable(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    match error.raw_os_error() {
        #[cfg(target_os = "linux")]
        Some(97 | 93) => true, // EAFNOSUPPORT | EPROTONOSUPPORT
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "ios",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        Some(47 | 43) => true, // EAFNOSUPPORT | EPROTONOSUPPORT
        #[cfg(windows)]
        Some(10047 | 10043) => true, // WSAEAFNOSUPPORT | WSAEPROTONOSUPPORT
        _ => false,
    }
}

/// Bind every listener in `targets` using `bind`.
///
/// Only an implicit default IPv6 target is skipped (with a warning) when `bind` reports that
/// IPv6 is unavailable on this host. Any other failure drops all earlier reservations and
/// returns an error naming `config_key` and the failing address.
pub(crate) fn bind_listeners_with<T, F>(
    config_key: &'static str,
    targets: &[ListenerBindTarget],
    bind: F,
) -> io::Result<Vec<T>>
where
    F: FnMut(SocketAddr) -> io::Result<T>,
{
    let skipped = crate::runtime_log::relay_default_ipv6_listener_skipped;
    bind_listeners(config_key, targets, bind, skipped)
}

/// [`bind_listeners_with`] for a role that logs a skipped address in its own words.
pub(crate) fn bind_listeners<T, F>(
    config_key: &'static str,
    targets: &[ListenerBindTarget],
    mut bind: F,
    skipped: impl Fn(&str, SocketAddr, &io::Error),
) -> io::Result<Vec<T>>
where
    F: FnMut(SocketAddr) -> io::Result<T>,
{
    let mut bound = Vec::with_capacity(targets.len());
    for target in targets {
        match bind(target.address) {
            Ok(listener) => bound.push(listener),
            Err(source)
                if target.implicit_default
                    && target.address.is_ipv6()
                    && is_ipv6_unavailable(&source) =>
            {
                skipped(config_key, target.address, &source);
            }
            Err(source) => {
                return Err(io::Error::new(
                    source.kind(),
                    format!("failed to bind {config_key} {}: {source}", target.address),
                ));
            }
        }
    }
    if bound.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("failed to bind {config_key}: no listener address could be bound"),
        ));
    }
    Ok(bound)
}

/// Bind a non-blocking TCP socket without calling `listen` yet.
///
/// IPv6 sockets enable `IPV6_V6ONLY`. When `reuse_address` is true, non-Windows sockets enable
/// `SO_REUSEADDR` (matching Mio; Windows `SO_REUSEADDR` allows binding a port another socket is
/// using). Callers that reserve a port before calling `listen` (such as Managed readiness) pass
/// `reuse_address = false` so another reuse-enabled socket cannot bind the reserved port first.
pub(crate) fn bind_tcp_socket(
    address: SocketAddr,
    reuse_address: bool,
) -> io::Result<socket2::Socket> {
    let domain = match address {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // Matches Mio: Windows SO_REUSEADDR allows binding a port another socket is using.
    #[cfg(not(windows))]
    if reuse_address {
        socket.set_reuse_address(true)?;
    }
    #[cfg(windows)]
    let _ = reuse_address;
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(address))?;
    Ok(socket)
}

/// Start listening on a bound non-blocking TCP socket and convert it to a Tokio `TcpListener`.
pub(crate) fn listen_tcp_socket(socket: socket2::Socket, backlog: i32) -> io::Result<TcpListener> {
    socket.listen(backlog)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// Bind and listen on a TCP address with `IPV6_V6ONLY` on IPv6 and `SO_REUSEADDR` on non-Windows.
pub(crate) fn bind_tcp_listener(address: SocketAddr, backlog: i32) -> io::Result<TcpListener> {
    let socket = bind_tcp_socket(address, true)?;
    listen_tcp_socket(socket, backlog)
}

/// Bind a non-blocking UDP socket with `IPV6_V6ONLY` on IPv6.
pub(crate) fn bind_udp_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = match address {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(address))?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::private_permissions::test_support::captured_warnings;

    use super::{
        DEFAULT_TCP_BACKLOG, ListenerBindTarget, bind_listeners_with, bind_tcp_listener,
        bind_udp_socket,
    };

    #[cfg(target_os = "linux")]
    const EAFNOSUPPORT: i32 = 97;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const EAFNOSUPPORT: i32 = 47;
    #[cfg(windows)]
    const EAFNOSUPPORT: i32 = 10047;

    struct ReservationGuard(Arc<AtomicUsize>);

    impl Drop for ReservationGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn default_listeners_bind_both_families_tcp_and_udp()
    -> Result<(), Box<dyn std::error::Error>> {
        let targets = [
            ListenerBindTarget::implicit_default("0.0.0.0:0".parse()?),
            ListenerBindTarget::implicit_default("[::]:0".parse()?),
        ];

        let tcp_listeners = bind_listeners_with("visitor-listeners", &targets, |addr| {
            bind_tcp_listener(addr, DEFAULT_TCP_BACKLOG)
        })?;
        assert_eq!(tcp_listeners.len(), 2);
        assert!(tcp_listeners[0].local_addr()?.is_ipv4());
        assert!(tcp_listeners[1].local_addr()?.is_ipv6());

        let udp_sockets = bind_listeners_with("tunnel-listeners", &targets, bind_udp_socket)?;
        assert_eq!(udp_sockets.len(), 2);
        assert!(udp_sockets[0].local_addr()?.is_ipv4());
        assert!(udp_sockets[1].local_addr()?.is_ipv6());
        Ok(())
    }

    #[test]
    fn implicit_ipv6_default_skips_with_warning_when_ipv6_unavailable()
    -> Result<(), Box<dyn std::error::Error>> {
        let targets = [
            ListenerBindTarget::implicit_default("0.0.0.0:443".parse()?),
            ListenerBindTarget::implicit_default("[::]:443".parse()?),
        ];

        for make_error in [
            || io::Error::from_raw_os_error(EAFNOSUPPORT),
            || io::Error::new(io::ErrorKind::AddrNotAvailable, "cannot assign [::]:443"),
            || io::Error::new(io::ErrorKind::Unsupported, "ipv6 unsupported"),
        ] {
            let (result, warnings) = captured_warnings(|| {
                bind_listeners_with("visitor-listeners", &targets, |addr| {
                    if addr.is_ipv6() {
                        Err(make_error())
                    } else {
                        Ok(addr)
                    }
                })
            });
            let bound = result?;
            assert_eq!(bound, vec!["0.0.0.0:443".parse::<SocketAddr>()?]);
            assert_eq!(warnings.len(), 1, "expected one skip warning: {warnings:?}");
            assert!(
                warnings[0].contains("relay default IPv6 listener skipped")
                    && warnings[0].contains("config-key=visitor-listeners")
                    && warnings[0].contains("bind-address=[::]:443"),
                "unexpected warning: {}",
                warnings[0]
            );
        }
        Ok(())
    }

    #[test]
    fn implicit_ipv6_default_fails_and_rolls_back_on_non_availability_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let targets = [
            ListenerBindTarget::implicit_default("0.0.0.0:443".parse()?),
            ListenerBindTarget::implicit_default("[::]:443".parse()?),
        ];

        for kind in [io::ErrorKind::AddrInUse, io::ErrorKind::PermissionDenied] {
            let dropped = Arc::new(AtomicUsize::new(0));
            let dropped_for_bind = dropped.clone();
            let (result, warnings) = captured_warnings(|| {
                bind_listeners_with("tunnel-listeners", &targets, |addr| {
                    if addr.is_ipv6() {
                        Err(io::Error::new(kind, "bind failed"))
                    } else {
                        Ok(ReservationGuard(dropped_for_bind.clone()))
                    }
                })
            });
            let error = result
                .err()
                .expect("non-availability error must fail startup");
            assert_eq!(error.kind(), kind);
            assert!(
                error
                    .to_string()
                    .contains("failed to bind tunnel-listeners [::]:443:"),
                "unexpected error: {error}"
            );
            assert_eq!(
                dropped.load(Ordering::SeqCst),
                1,
                "earlier IPv4 reservation must be released on failure"
            );
            assert!(
                warnings.is_empty(),
                "must not emit skip warning: {warnings:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn explicit_ipv6_entry_never_skips_even_when_ipv6_unavailable()
    -> Result<(), Box<dyn std::error::Error>> {
        let targets = [
            ListenerBindTarget::explicit("0.0.0.0:443".parse()?),
            ListenerBindTarget::explicit("[::]:443".parse()?),
        ];

        for make_error in [
            || io::Error::from_raw_os_error(EAFNOSUPPORT),
            || io::Error::new(io::ErrorKind::AddrNotAvailable, "cannot assign [::]:443"),
        ] {
            let dropped = Arc::new(AtomicUsize::new(0));
            let dropped_for_bind = dropped.clone();
            let (result, warnings) = captured_warnings(|| {
                bind_listeners_with("visitor-listeners", &targets, |addr| {
                    if addr.is_ipv6() {
                        Err(make_error())
                    } else {
                        Ok(ReservationGuard(dropped_for_bind.clone()))
                    }
                })
            });
            let error = result
                .err()
                .expect("explicit IPv6 failure must stop startup");
            assert!(
                error
                    .to_string()
                    .contains("failed to bind visitor-listeners [::]:443:"),
                "unexpected error: {error}"
            );
            assert_eq!(
                dropped.load(Ordering::SeqCst),
                1,
                "earlier IPv4 reservation must be released on failure"
            );
            assert!(
                warnings.is_empty(),
                "must not emit skip warning: {warnings:?}"
            );
        }
        Ok(())
    }
}
