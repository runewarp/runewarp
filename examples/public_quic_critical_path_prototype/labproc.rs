//! PROTOTYPE separate-process lab for the Docker follow-up checks: `certs`, `relay-proc` and
//! `endpoint-proc`. Each process prints timestamped status lines (`T <unix ms> ...`) whenever its
//! Tunnel ceiling, path MTU or counters change, so a harness can line them up with Chrome.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::CertificateDer;
use tokio::io::AsyncWriteExt;

use crate::endpoint::EndpointSide;
use crate::lab::{Cert, Error, client_config, server_config};
use crate::relay::{Relay, RelayConfig};

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn transport(side_is_endpoint: bool) -> quinn::TransportConfig {
    // Mirrors src/tunnel/config.rs: Quinn MTU defaults unless overridden, 60 s idle timeout, and
    // Endpoint-only 20 s keepalives.
    let mut transport = quinn::TransportConfig::default();
    let min_mtu: u16 = env("MIN_MTU", "1200").parse().unwrap();
    transport.min_mtu(min_mtu).initial_mtu(min_mtu);
    if let Ok(ms) = std::env::var("BH_COOLDOWN_MS") {
        let mut mtud = quinn::MtuDiscoveryConfig::default();
        mtud.black_hole_cooldown(Duration::from_millis(ms.parse().unwrap()));
        transport.mtu_discovery_config(Some(mtud));
    }
    transport.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
    transport.keep_alive_interval(side_is_endpoint.then_some(Duration::from_secs(20)));
    transport.datagram_receive_buffer_size(Some(4 << 20));
    transport.datagram_send_buffer_size(4 << 20);
    transport.receive_window((64u32 * 1024 * 1024).into());
    transport.stream_receive_window(1_250_000u32.into());
    transport
}

fn conn_status(conn: &quinn::Connection, ceiling: Option<usize>) -> String {
    let stats = conn.stats();
    format!(
        "ceiling={} mtu={} black_holes={} lost_pkts={} probes={}/{} rtt_ms={}",
        ceiling.map(|c| c.to_string()).unwrap_or("-".into()),
        stats.path.current_mtu,
        stats.path.black_holes_detected,
        stats.path.lost_packets,
        stats.path.sent_plpmtud_probes,
        stats.path.lost_plpmtud_probes,
        stats.path.rtt.as_millis(),
    )
}

/// `certs <dir> <relay-host> <public hosts...>`: one self-signed cert per hostname, all on one
/// key (one SPKI pin for Chrome, but no cert covers two hostnames, so Chrome cannot coalesce).
pub fn certs(args: &[String]) -> Result<(), Error> {
    let dir = Path::new(&args[0]);
    std::fs::create_dir_all(dir)?;
    let relay = Cert::new(&[args[1].as_str()]);
    std::fs::write(dir.join("relay.der"), relay.der.as_ref())?;
    std::fs::write(dir.join("relay.key.der"), relay.key_der())?;
    let key = rcgen::KeyPair::generate()?;
    let mut caddy = String::from(
        "{\n\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n\tlog default {\n\t\tlevel WARN\n\t}\n}\n",
    );
    let mut spki = String::new();
    for host in &args[2..] {
        let cert = rcgen::CertificateParams::new(vec![host.clone()])?.self_signed(&key)?;
        spki = crate::spki_hash(cert.der());
        std::fs::write(dir.join(format!("{host}.pem")), cert.pem())?;
        caddy += &format!(
            "https://{host} {{\n\ttls /lab/certs/{host}.pem /lab/certs/pub.key\n\theader Access-Control-Allow-Origin *\n\theader Timing-Allow-Origin *\n\theader Cache-Control no-store\n\troot * /lab/www\n\tfile_server\n}}\n"
        );
    }
    std::fs::write(dir.join("pub.key"), key.serialize_pem())?;
    std::fs::write(dir.join("Caddyfile"), caddy)?;
    std::fs::write(dir.join("spki.txt"), spki)?;
    Ok(())
}

/// Relay: shared UDP socket (Tunnel + Visitor QUIC) and a TCP listener whose connections ride WT
/// bidi streams to the Endpoint.
pub async fn relay_proc() -> Result<(), Error> {
    let dir = env("CERT_DIR", "/lab/certs");
    let cert = Cert::from_der(
        std::fs::read(format!("{dir}/relay.der"))?,
        std::fs::read(format!("{dir}/relay.key.der"))?,
    );
    let bind: SocketAddr = env("BIND", "0.0.0.0:443").parse()?;
    let socket = std::net::UdpSocket::bind(bind)?;
    let relay = Relay::start(
        socket,
        server_config(&cert, b"h3", transport(false)),
        RelayConfig {
            relay_hostnames: vec![env("RELAY_HOST", "relay.lab.test")],
            quic_hostnames: env("QUIC_HOSTS", "a.lab.test")
                .split(',')
                .map(str::to_string)
                .collect(),
            idle_timeout: Duration::from_secs(env("ASSOC_IDLE_SECS", "30").parse()?),
            rebind_budget: false,
            fanout_ambiguous: false,
        },
    )
    .await?;
    println!("T {} relay listening udp+tcp {bind}", now_ms());
    let tcp = tokio::net::TcpListener::bind(bind).await?;
    let tcp_relay = relay.clone();
    tokio::spawn(async move {
        while let Ok((visitor, from)) = tcp.accept().await {
            let Some(carrier) = tcp_relay.carrier() else {
                println!("T {} relay tcp from {from}: no tunnel, closing", now_ms());
                continue;
            };
            tokio::spawn(async move {
                let Ok((mut tr, mut tw)) = carrier.open_stream().await else {
                    return;
                };
                let (mut vr, mut vw) = visitor.into_split();
                let up = async {
                    let _ = tokio::io::copy(&mut vr, &mut tw).await;
                    let _ = tw.shutdown().await;
                };
                let down = async {
                    let _ = tokio::io::copy(&mut tr, &mut vw).await;
                    let _ = vw.shutdown().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    let mut printed_log = 0;
    let mut last = String::new();
    let mut last_print = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stats = relay.stats();
        for line in &stats.log[printed_log..] {
            println!("T {} relay log {line}", now_ms());
        }
        printed_log = stats.log.len();
        let conn = relay.tunnel_connection();
        let status = format!(
            "{} assocs={} gro_batches={} admitted={} refused_ceiling={} drop_too_large={} drop_unknown={} drop_no_tunnel={} retired={} visitor_initials={:?} backend_initials={:?}",
            conn.as_ref()
                .map(|c| conn_status(c, relay.tunnel_ceiling()))
                .unwrap_or("tunnel=none".into()),
            relay.associations().len(),
            stats.gro_batches,
            stats.admitted,
            stats.admission_refused_ceiling,
            stats.drop_too_large,
            stats.drop_unknown,
            stats.drop_no_tunnel,
            stats.retired,
            tail(&stats.visitor_initial_sizes),
            tail(&stats.backend_initial_sizes),
        );
        let changed = strip_rtt(&status) != strip_rtt(&last);
        if changed || last_print.elapsed() > Duration::from_secs(5) {
            println!("T {} relay {status}", now_ms());
            last = status;
            last_print = std::time::Instant::now();
        }
    }
}

fn tail(v: &[usize]) -> &[usize] {
    &v[v.len().saturating_sub(4)..]
}

fn strip_rtt(s: &str) -> String {
    s.split(' ')
        .filter(|w| !w.starts_with("rtt_ms="))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Endpoint: reconnecting Tunnel to the Relay, Visitor QUIC to `SERVICES`, TCP streams to
/// `TCP_BACKEND`.
pub async fn endpoint_proc() -> Result<(), Error> {
    let dir = env("CERT_DIR", "/lab/certs");
    let relay_cert = CertificateDer::from(std::fs::read(format!("{dir}/relay.der"))?);
    let relay_addr: SocketAddr = env("RELAY_ADDR", "10.81.0.2:443").parse()?;
    let relay_host = env("RELAY_HOST", "relay.lab.test");
    let tcp_backend: SocketAddr = env("TCP_BACKEND", "127.0.0.1:443").parse()?;
    let services: HashMap<String, SocketAddr> = env("SERVICES", "*=127.0.0.1:443")
        .split(',')
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k.to_string(), v.parse().unwrap())
        })
        .collect();
    loop {
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap())?;
        endpoint.set_default_client_config(client_config(
            &[relay_cert.clone()],
            b"h3",
            transport(true),
        ));
        let started = std::time::Instant::now();
        let side = match tokio::time::timeout(
            Duration::from_secs(10),
            EndpointSide::connect(endpoint, relay_addr, &relay_host, services.clone()),
        )
        .await
        {
            Ok(Ok(side)) => side,
            Ok(Err(err)) => {
                println!("T {} endpoint tunnel connect failed: {err}", now_ms());
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(_) => {
                println!("T {} endpoint tunnel connect timed out", now_ms());
                continue;
            }
        };
        println!(
            "T {} endpoint tunnel WebTransport session up in {} ms",
            now_ms(),
            started.elapsed().as_millis()
        );
        let session = side.session.clone();
        let streams = tokio::spawn(async move {
            while let Some(stream) = session.accept_bi().await {
                tokio::spawn(async move {
                    let Ok(backend) = tokio::net::TcpStream::connect(tcp_backend).await else {
                        return;
                    };
                    let (mut tr, mut tw) = tokio::io::split(stream);
                    let (mut br, mut bw) = backend.into_split();
                    let up = async {
                        let _ = tokio::io::copy(&mut tr, &mut bw).await;
                        let _ = bw.shutdown().await;
                    };
                    let down = async {
                        let _ = tokio::io::copy(&mut br, &mut tw).await;
                        let _ = tw.shutdown().await;
                    };
                    tokio::join!(up, down);
                });
            }
        });
        let mut last = String::new();
        let mut last_print = std::time::Instant::now();
        loop {
            tokio::select! {
                _ = side.conn.closed() => break,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            let s = side.stats();
            let status = format!(
                "{} assocs={} refused_ceiling={} drop_too_large={} to_backend={} from_backend={} closed={}",
                conn_status(&side.conn, side.carrier.ceiling()),
                side.association_count(),
                s.refused_ceiling,
                s.drop_too_large,
                s.to_backend,
                s.from_backend,
                s.closed,
            );
            let changed = strip_rtt(&status)
                .split(' ')
                .filter(|w| !w.starts_with("to_backend=") && !w.starts_with("from_backend="))
                .collect::<Vec<_>>()
                != strip_rtt(&last)
                    .split(' ')
                    .filter(|w| !w.starts_with("to_backend=") && !w.starts_with("from_backend="))
                    .collect::<Vec<_>>();
            if changed || last_print.elapsed() > Duration::from_secs(5) {
                println!("T {} endpoint {status}", now_ms());
                last = status;
                last_print = std::time::Instant::now();
            }
        }
        streams.abort();
        println!(
            "T {} endpoint tunnel closed: {:?}; reconnecting",
            now_ms(),
            side.conn.close_reason()
        );
        drop(side);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
