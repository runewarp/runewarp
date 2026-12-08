//! PROTOTYPE — throwaway Public QUIC critical-path packet lab for runewarp/runewarp#180.
//! Not production code; it lives on a throwaway branch and never lands on `main`.
//!
//! Question: can one shared UDP socket own both Tunnel connections and blind Visitor QUIC
//! passthrough, relay real HTTP/3 to real Local backends, survive Retry, CID rotation, several
//! connections per Visitor tuple, Visitor rebinding and Endpoint migration, respect the Tunnel's
//! datagram ceiling, and tear down cleanly?
//!
//! Run: cargo run --example public_quic_critical_path_prototype [scenario...]
//!
//! Carrier note: the Tunnel here is a plain Quinn connection whose DATAGRAMs carry exactly the
//! bytes a WebTransport datagram would (Quarter Stream ID, association, path, packet), with a
//! line-based control stream standing in for application-level association control. #252 already
//! proved the real h3 WebTransport carrier on loopback; this lab is about the packet path.

#![allow(dead_code, clippy::all)]

mod carrier;
mod endpoint;
mod lab;
mod labproc;
mod relay;
mod shim;
mod wire;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use lab::{
    Cert, Error, H3Visitor, LabOptions, lab, quinn_backend, visitor_endpoint, wait_for_ceiling,
};
use relay::{MIN_INNER, framing_len};

struct Report {
    rows: Vec<(String, bool, String)>,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, evidence: impl Into<String>) {
        let evidence = evidence.into();
        println!(
            "  [{}] {name}: {evidence}",
            if ok { "PASS" } else { "FAIL" }
        );
        self.rows.push((name.to_string(), ok, evidence));
    }
}

fn want(args: &[String], name: &str) -> bool {
    args.is_empty() || args.iter().any(|a| a == name)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("certs") => return labproc::certs(&args[1..]),
        Some("relay-proc") => return labproc::relay_proc().await,
        Some("endpoint-proc") => return labproc::endpoint_proc().await,
        _ => {}
    }
    let scratch =
        std::env::temp_dir().join(format!("runewarp-180-prototype-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let mut report = Report { rows: Vec::new() };

    let backend_cert = Cert::new(&[
        "pub.test",
        "retry.test",
        "rotate.test",
        "rotate1.test",
        "rotate2.test",
        "rotate3.test",
    ]);
    let caddy = lab::caddy(&scratch.join("caddy"), "caddy.test").await;
    println!(
        "Caddy backend: {}",
        caddy
            .as_ref()
            .map(|c| c.addr.to_string())
            .unwrap_or("unavailable".into())
    );
    let mut roots = vec![backend_cert.der.clone()];
    if let Some(c) = &caddy {
        roots.push(c.root.clone());
    }

    if want(&args, "critical-path") {
        critical_path(&mut report, &backend_cert, caddy.as_ref(), &roots).await?;
    }
    if want(&args, "unauthorized") {
        unauthorized(&mut report, &roots).await?;
    }
    if want(&args, "retry") {
        retry(&mut report, &backend_cert, &roots).await?;
    }
    if want(&args, "multi-conn") {
        multi_conn(&mut report, &backend_cert, caddy.as_ref(), &roots).await?;
    }
    if want(&args, "cid-rotation") {
        cid_rotation(&mut report, &backend_cert, &roots).await?;
    }
    if want(&args, "aliases") {
        aliases(&mut report, &backend_cert, &roots).await?;
    }
    if want(&args, "wildcard") {
        wildcard(&mut report);
    }
    if want(&args, "mtu") {
        mtu(&mut report, &backend_cert, caddy.as_ref(), &roots).await?;
    }
    if want(&args, "rebinding") {
        rebinding(&mut report, &backend_cert, caddy.as_ref(), &roots).await?;
    }
    if want(&args, "tunnel-migration") {
        tunnel_migration(&mut report, &backend_cert, &roots).await?;
    }
    if want(&args, "browser") {
        browser(&mut report, &backend_cert, caddy.as_ref(), &scratch).await?;
    }
    if want(&args, "teardown") {
        teardown(&mut report, &backend_cert, &roots).await?;
    }

    println!("\n=== Summary ===");
    for (name, ok, evidence) in &report.rows {
        println!(
            "{} | {name} | {evidence}",
            if *ok { "PASS" } else { "FAIL" }
        );
    }
    if std::env::var("KEEP").is_err() {
        let _ = std::fs::remove_dir_all(&scratch);
    } else {
        println!("scratch kept at {}", scratch.display());
    }
    Ok(())
}

async fn critical_path(
    report: &mut Report,
    cert: &Cert,
    caddy: Option<&lab::Caddy>,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!(
        "\n== critical-path: shared socket, classification, blind relay to real HTTP/3 backends =="
    );
    let backend = quinn_backend(cert, false, None).await;
    let mut services = HashMap::from([("pub.test".to_string(), backend.addr)]);
    if let Some(c) = caddy {
        services.insert("caddy.test".into(), c.addr);
    }
    let lab = lab(LabOptions {
        services,
        quic_hostnames: vec!["pub.test", "caddy.test"],
        ..Default::default()
    })
    .await;
    report.check(
        "tunnel over shared socket",
        lab.endpoint.is_some(),
        format!(
            "error={:?} stats.tunnel_client_hello_datagrams={:?}",
            lab.tunnel_error,
            lab.relay.stats().tunnel_client_hello_datagrams
        ),
    );
    let initial_ceiling = lab.relay.tunnel_ceiling();
    let need = MIN_INNER + framing_len(0, 0);
    let (ceiling, waited) = wait_for_ceiling(&lab, need, Duration::from_secs(5)).await;
    report.check(
        "tunnel ceiling reaches admission gate",
        ceiling.is_some_and(|c| c >= need),
        format!("at connect {initial_ceiling:?}, after {waited:?} {ceiling:?}, need {need}"),
    );
    let visitor = visitor_endpoint(roots);
    let mut v = H3Visitor::connect(&visitor, lab.relay.addr, "pub.test").await?;
    let (status, len, server) = v.get("pub.test", "/").await?;
    report.check(
        "quinn backend GET via relay",
        status == 200 && server == "quinn-h3-backend",
        format!("status={status} len={len} server={server}"),
    );
    let (status, len, _) = v.get("pub.test", "/big").await?;
    report.check(
        "quinn backend 300 KB GET",
        status == 200 && len == 300_000,
        format!("status={status} len={len}"),
    );
    if caddy.is_some() {
        let mut c = H3Visitor::connect(&visitor, lab.relay.addr, "caddy.test").await?;
        let (status, len, server) = c.get("caddy.test", "/").await?;
        report.check(
            "caddy (quic-go) GET via relay",
            status == 200 && server.contains("Caddy"),
            format!("status={status} len={len} server={server}"),
        );
        let (status, len, _) = c.get("caddy.test", "/big").await?;
        report.check(
            "caddy 300 KB GET",
            status == 200 && len == 300_000,
            format!("status={status} len={len}"),
        );
    }
    let stats = lab.relay.stats();
    for line in &stats.log {
        println!("    relay: {line}");
    }
    println!(
        "    Initial datagram sizes: visitor {:?}, backend {:?} (pub.test = Quinn, caddy.test = quic-go)",
        stats.visitor_initial_sizes, stats.backend_initial_sizes
    );
    println!(
        "    relay stats: to_quinn={} admitted={} by_dcid={} by_tuple={} learned_from_return={} drop_unknown={} drop_ambiguous={} drop_too_large={}",
        stats.to_quinn,
        stats.admitted,
        stats.routed_by_dcid,
        stats.routed_by_tuple,
        stats.learned_from_return,
        stats.drop_unknown,
        stats.drop_ambiguous,
        stats.drop_too_large
    );
    println!(
        "    endpoint stats: {:?}",
        lab.endpoint.as_ref().map(|e| e.stats())
    );
    Ok(())
}

fn closed_with(err: &str, code: &str) -> bool {
    err.contains(code)
}

async fn unauthorized(
    report: &mut Report,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== unauthorized: Visitor SNI without a QUIC route gets an Initial close ==");
    let lab = lab(LabOptions {
        quic_hostnames: vec!["pub.test"],
        ..Default::default()
    })
    .await;
    let visitor = visitor_endpoint(roots);
    let err = match visitor.connect(lab.relay.addr, "nope.test")?.await {
        Ok(_) => "connected".to_string(),
        Err(err) => format!("{err:?}"),
    };
    let stats = lab.relay.stats();
    report.check(
        "unauthorized hostname -> CRYPTO_ERROR 0x0170",
        closed_with(&err, "Code::crypto(70)")
            || closed_with(&err, "0x170")
            || closed_with(&err, "crypto(70)"),
        format!(
            "visitor saw {err}; initial_close_sent={}",
            stats.initial_close_sent
        ),
    );
    Ok(())
}

async fn retry(
    report: &mut Report,
    cert: &Cert,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== retry: backend-originated Retry changes the next Initial's DCID ==");
    let backend = quinn_backend(cert, true, None).await;
    let lab = lab(LabOptions {
        services: HashMap::from([("retry.test".into(), backend.addr)]),
        quic_hostnames: vec!["retry.test"],
        ..Default::default()
    })
    .await;
    let visitor = visitor_endpoint(roots);
    let result = async {
        let mut v = H3Visitor::connect(&visitor, lab.relay.addr, "retry.test").await?;
        v.get("retry.test", "/").await
    }
    .await;
    let stats = lab.relay.stats();
    report.check(
        "backend Retry keeps packet ownership",
        result.as_ref().is_ok_and(|r| r.0 == 200)
            && stats.retry_scids_learned >= 1
            && stats.admitted == 1,
        format!(
            "get={:?} retry_scids_learned={} admitted={} by_dcid={}",
            result.map(|r| r.0),
            stats.retry_scids_learned,
            stats.admitted,
            stats.routed_by_dcid
        ),
    );
    Ok(())
}

async fn multi_conn(
    report: &mut Report,
    cert: &Cert,
    caddy: Option<&lab::Caddy>,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== multi-conn: several QUIC connections from one Visitor tuple ==");
    let backend = quinn_backend(cert, false, None).await;
    let mut services = HashMap::from([("pub.test".to_string(), backend.addr)]);
    let mut targets = vec!["pub.test"; 4];
    if let Some(c) = caddy {
        services.insert("caddy.test".into(), c.addr);
        targets.extend(["caddy.test"; 2]);
    }
    let lab = lab(LabOptions {
        services,
        quic_hostnames: vec!["pub.test", "caddy.test"],
        ..Default::default()
    })
    .await;
    let visitor = visitor_endpoint(roots); // one socket => one Visitor tuple for every connection
    let mut tasks = Vec::new();
    for host in targets.clone() {
        let mut v = H3Visitor::connect(&visitor, lab.relay.addr, host).await?;
        tasks.push(tokio::spawn(async move {
            let mut ok = 0;
            for i in 0..10 {
                let path = if i % 3 == 0 { "/big" } else { "/" };
                if v.get(host, path).await.is_ok_and(|r| r.0 == 200) {
                    ok += 1;
                }
            }
            ok
        }));
    }
    let mut oks = Vec::new();
    for task in tasks {
        oks.push(task.await?);
    }
    let stats = lab.relay.stats();
    report.check(
        "several connections share one Visitor tuple",
        oks.iter().all(|ok| *ok == 10) && stats.drop_ambiguous == 0,
        format!("targets={targets:?} ok_per_conn={oks:?} tuple={} admitted={} drop_ambiguous={} by_tuple={}", visitor.local_addr()?, stats.admitted, stats.drop_ambiguous, stats.routed_by_tuple),
    );
    Ok(())
}

async fn cid_rotation(
    report: &mut Report,
    cert: &Cert,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!(
        "\n== cid-rotation: backends rotate CIDs every 150 ms (encrypted NEW/RETIRE_CONNECTION_ID) =="
    );
    for (conns_per_tuple, fanout) in [(1usize, false), (3, false), (3, true)] {
        // One distinct backend per connection, so a fanned-out copy reaching the wrong backend
        // cannot be rescued by that backend's own CID routing.
        let hosts: Vec<&'static str> =
            ["rotate1.test", "rotate2.test", "rotate3.test"][..conns_per_tuple].to_vec();
        let mut backends = Vec::new();
        let mut services = HashMap::new();
        for host in &hosts {
            let backend = quinn_backend(cert, false, Some(Duration::from_millis(150))).await;
            services.insert(host.to_string(), backend.addr);
            backends.push(backend);
        }
        let lab = lab(LabOptions {
            services,
            quic_hostnames: hosts.clone(),
            fanout_ambiguous: fanout,
            ..Default::default()
        })
        .await;
        let visitor = visitor_endpoint(roots);
        let mut tasks = Vec::new();
        for host in hosts.clone() {
            let mut v = H3Visitor::connect(&visitor, lab.relay.addr, host).await?;
            tasks.push(tokio::spawn(async move {
                let mut ok = 0;
                for _ in 0..20 {
                    if v.get(host, "/").await.is_ok_and(|r| r.0 == 200) {
                        ok += 1;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                ok
            }));
        }
        let mut oks = Vec::new();
        for task in tasks {
            oks.push(task.await?);
        }
        let stats = lab.relay.stats();
        let challenges: u64 = backends
            .iter()
            .flat_map(|b| {
                b.conns
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|c| c.stats().frame_tx.path_challenge)
                    .collect::<Vec<_>>()
            })
            .sum();
        let ok = oks.iter().all(|ok| *ok == 20);
        report.check(
            &format!("CID rotation, {conns_per_tuple} connection(s) on one tuple, fanout={fanout}"),
            if conns_per_tuple == 1 { ok } else { true },
            format!(
                "ok_per_conn={oks:?}/20 learned_by_tuple={} drop_ambiguous={} fanned_out_packets={} backend PATH_CHALLENGEs={challenges}{}",
                stats.learned_by_tuple,
                stats.drop_ambiguous,
                stats.fanout,
                if conns_per_tuple > 1 { " (informational)" } else { "" }
            ),
        );
    }
    Ok(())
}

async fn aliases(
    report: &mut Report,
    cert: &Cert,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== aliases: Relay hostname aliases on a shared socket ==");
    let configured = lab(LabOptions {
        relay_hostnames: vec!["relay.test", "relay-alias.test"],
        tunnel_sni: "relay-alias.test",
        ..Default::default()
    })
    .await;
    report.check(
        "configured alias SNI -> Tunnel",
        configured.endpoint.is_some(),
        format!("error={:?}", configured.tunnel_error),
    );
    let unlisted = lab(LabOptions {
        tunnel_sni: "unlisted-alias.test",
        ..Default::default()
    })
    .await;
    report.check(
        "unlisted alias SNI fails closed as a Visitor",
        unlisted.endpoint.is_none() && unlisted.relay.stats().initial_close_sent == 1,
        format!(
            "error={:?} initial_close_sent={}",
            unlisted.tunnel_error,
            unlisted.relay.stats().initial_close_sent
        ),
    );
    let backend = quinn_backend(cert, false, None).await;
    let shadow = lab(LabOptions {
        services: HashMap::from([("relay.test".into(), backend.addr)]),
        quic_hostnames: vec!["relay.test"],
        ..Default::default()
    })
    .await;
    let visitor = visitor_endpoint(roots);
    let err = match visitor.connect(shadow.relay.addr, "relay.test")?.await {
        Ok(_) => "connected".to_string(),
        Err(err) => err.to_string(),
    };
    let stats = shadow.relay.stats();
    report.check(
        "Public hostname equal to a Relay hostname is shadowed",
        stats.admitted == 0 && stats.tunnel_client_hello_datagrams.len() == 2,
        format!("visitor error={err}; tunnel classifications={} admitted={} => config must reject the overlap", stats.tunnel_client_hello_datagrams.len(), stats.admitted),
    );
    Ok(())
}

fn bind(addr: &str, reuse: bool) -> std::io::Result<std::net::UdpSocket> {
    let addr: std::net::SocketAddr = addr.parse().unwrap();
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if reuse {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn wildcard(report: &mut Report) {
    println!(
        "\n== wildcard: bind overlap between tunnel-listeners and visitor-quic-listeners ({}) ==",
        std::env::consts::OS
    );
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cases: [(&str, &str, bool); 5] = [
        ("0.0.0.0", "127.0.0.1", false),
        ("127.0.0.1", "0.0.0.0", false),
        ("0.0.0.0", "0.0.0.0", false),
        ("[::]", "0.0.0.0", false),
        ("0.0.0.0", "127.0.0.1", true),
    ];
    let mut results = Vec::new();
    for (first, second, reuse) in cases {
        let a = bind(&format!("{first}:{port}"), reuse);
        let b = bind(&format!("{second}:{port}"), reuse);
        let mut outcome = match (&a, &b) {
            (Ok(_), Ok(_)) => "both bound".to_string(),
            (Ok(_), Err(e)) => format!("second failed: {}", e.kind()),
            (Err(e), _) => format!("first failed: {e}"),
        };
        if let (Ok(a), Ok(b)) = (&a, &b) {
            if first != "[::]" {
                a.set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                b.set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                probe.send_to(b"x", ("127.0.0.1", port)).unwrap();
                let mut buf = [0u8; 4];
                let got_a = a.recv(&mut buf).is_ok();
                let got_b = b.recv(&mut buf).is_ok();
                outcome += &format!("; datagram to 127.0.0.1 reached first={got_a} second={got_b}");
            }
        }
        println!("    {first} then {second} reuseaddr={reuse}: {outcome}");
        results.push(((first, second, reuse), outcome));
    }
    let fails_closed = results[..3].iter().all(|(_, o)| o.contains("failed"));
    let families_independent = results[3].1.starts_with("both bound");
    report.check(
        "wildcard overlap fails closed without SO_REUSEADDR",
        fails_closed && families_independent,
        format!(
            "{:?}",
            results
                .iter()
                .map(|(c, o)| format!("{}+{} reuse={}: {o}", c.0, c.1, c.2))
                .collect::<Vec<_>>()
        ),
    );
}

async fn mtu(
    report: &mut Report,
    cert: &Cert,
    caddy: Option<&lab::Caddy>,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== mtu: live two-way datagram ceiling, inner PMTUD, and Tunnel PMTU shrink ==");
    let framing: Vec<(u64, usize)> = [0u64, 63, 64, 16_383, 16_384]
        .iter()
        .map(|a| (*a, framing_len(*a, 0)))
        .collect();
    println!("    framing bytes by association id (path 0): {framing:?}");
    // Shrink the Tunnel path to 1,350-byte UDP payloads: above the ~1,325 floor that a quic-go
    // 1,280-byte Initial needs, below the 1,452 the Tunnel discovered.
    const SHRINK: usize = 1350;
    let configs: [(u16, Option<Duration>, &str); 3] = [
        (
            1200,
            None,
            "min_mtu 1200, black_hole_cooldown 60 s (default)",
        ),
        (
            1200,
            Some(Duration::from_secs(2)),
            "min_mtu 1200, black_hole_cooldown 2 s",
        ),
        (1280, None, "min_mtu 1280"),
    ];
    for (min_mtu, cooldown, label) in configs {
        let mut runs = Vec::new();
        for run in 0..3 {
            let backend = quinn_backend(cert, false, None).await;
            let mut services = HashMap::from([("pub.test".to_string(), backend.addr)]);
            if let Some(c) = caddy {
                services.insert("caddy.test".into(), c.addr);
            }
            let lab = lab(LabOptions {
                services,
                quic_hostnames: vec!["pub.test", "caddy.test"],
                min_mtu,
                black_hole_cooldown: cooldown,
                via_shim: true,
                ..Default::default()
            })
            .await;
            let endpoint = lab.endpoint.clone().unwrap();
            let (relay_ceiling, _) = wait_for_ceiling(&lab, 1400, Duration::from_secs(3)).await;
            let endpoint_ceiling = endpoint.conn.max_datagram_size();
            let visitor = visitor_endpoint(roots);
            let mut q = H3Visitor::connect(&visitor, lab.relay.addr, "pub.test").await?;
            let mut c = match caddy {
                Some(_) => Some(H3Visitor::connect(&visitor, lab.relay.addr, "caddy.test").await?),
                None => None,
            };
            for _ in 0..3 {
                q.get("pub.test", "/big").await?;
                if let Some(c) = c.as_mut() {
                    c.get("caddy.test", "/big").await?;
                }
            }
            let inner_mtu = q.conn.stats().path.current_mtu;
            if run == 0 && min_mtu == 1200 && cooldown.is_none() {
                let need = MIN_INNER + framing_len(0, 0);
                report.check(
                    "two-way ceiling and inner PMTUD",
                    relay_ceiling.is_some_and(|c| c >= need) && endpoint_ceiling.is_some_and(|c| c >= need) && usize::from(inner_mtu) + framing_len(0, 0) <= relay_ceiling.unwrap(),
                    format!(
                        "relay->endpoint ceiling {relay_ceiling:?}, endpoint->relay {endpoint_ceiling:?} (Quinn PMTUD upper bound 1452); inner Quinn Visitor MTU settled at {inner_mtu}; oversize drops relay={} endpoint={}",
                        lab.relay.stats().drop_too_large,
                        endpoint.stats().drop_too_large
                    ),
                );
            }
            // Shrink, then force large-packet loss so black-hole detection runs.
            let shim = lab.tunnel_shim.clone().unwrap();
            shim.drop_over.store(SHRINK, Ordering::Relaxed);
            let shrink_at = std::time::Instant::now();
            let mut fell_to = endpoint.conn.max_datagram_size();
            for _ in 0..10 {
                endpoint.blast(10);
                tokio::time::sleep(Duration::from_millis(100)).await;
                fell_to = fell_to.min(endpoint.conn.max_datagram_size());
            }
            // Recovery: try each existing association for up to 12 s.
            let mut q_ok = None;
            let mut c_ok = None;
            while shrink_at.elapsed() < Duration::from_secs(12)
                && (q_ok.is_none() || (c.is_some() && c_ok.is_none()))
            {
                if q_ok.is_none()
                    && tokio::time::timeout(Duration::from_secs(2), q.get("pub.test", "/big"))
                        .await
                        .is_ok_and(|r| r.is_ok_and(|r| r.0 == 200))
                {
                    q_ok = Some(shrink_at.elapsed().as_secs());
                }
                if let Some(cv) = c.as_mut() {
                    if c_ok.is_none()
                        && tokio::time::timeout(
                            Duration::from_secs(2),
                            cv.get("caddy.test", "/big"),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok_and(|r| r.0 == 200))
                    {
                        c_ok = Some(shrink_at.elapsed().as_secs());
                    }
                }
            }
            let final_ceiling = endpoint.conn.max_datagram_size();
            // New Visitors after the shrink (quic-go Initials are 1,280 bytes).
            let fresh_visitor = visitor_endpoint(roots);
            let fresh_q = async {
                let mut f = H3Visitor::connect(&fresh_visitor, lab.relay.addr, "pub.test").await?;
                f.get("pub.test", "/").await
            }
            .await
            .is_ok();
            let fresh_c = match caddy {
                Some(_) => async {
                    let mut f =
                        H3Visitor::connect(&fresh_visitor, lab.relay.addr, "caddy.test").await?;
                    f.get("caddy.test", "/").await
                }
                .await
                .is_ok(),
                None => false,
            };
            let line = format!(
                "endpoint ceiling fell to {fell_to:?}, then {final_ceiling:?}; existing Quinn assoc ok after {q_ok:?} s, Caddy after {c_ok:?} s; new Quinn Visitor {fresh_q}, new Caddy Visitor {fresh_c}; endpoint refused_ceiling={}",
                endpoint.stats().refused_ceiling
            );
            println!("    {label} run {run}: {line}");
            runs.push((fell_to, final_ceiling, q_ok, c_ok, fresh_q, fresh_c));
        }
        let detected = runs
            .iter()
            .filter(|r| r.0.is_some_and(|c| c < 1300))
            .count();
        let q_recovered = runs.iter().filter(|r| r.2.is_some()).count();
        let c_recovered = runs.iter().filter(|r| r.3.is_some()).count();
        let fresh_q = runs.iter().filter(|r| r.4).count();
        let fresh_c = runs.iter().filter(|r| r.5).count();
        report.check(
            &format!("{label}: Tunnel PMTU shrink to {SHRINK} (3 runs)"),
            true,
            format!(
                "black hole detected {detected}/3; existing assoc recovered: Quinn {q_recovered}/3, Caddy {c_recovered}/3; new Visitors: Quinn {fresh_q}/3, Caddy {fresh_c}/3 (informational)"
            ),
        );
    }
    Ok(())
}

async fn rebinding(
    report: &mut Report,
    cert: &Cert,
    caddy: Option<&lab::Caddy>,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== rebinding: Visitor NAT rebinding, mirrored to a new backend source port ==");
    let backend = quinn_backend(cert, false, None).await;
    let mut services = HashMap::from([("pub.test".to_string(), backend.addr)]);
    let mut hosts = vec!["pub.test"];
    if let Some(c) = caddy {
        services.insert("caddy.test".into(), c.addr);
        hosts.push("caddy.test");
    }
    for budget in [false, true] {
        println!("  -- relay rebind budget: {budget}");
        let lab = lab(LabOptions {
            services: services.clone(),
            quic_hostnames: vec!["pub.test", "caddy.test"],
            rebind_budget: budget,
            ..Default::default()
        })
        .await;
        for host in hosts.clone() {
            // (a) genuine NAT rebinding: the Visitor keeps its DCID, the NAT changes its port.
            let nat = shim::Shim::start(lab.relay.addr).await;
            let visitor = visitor_endpoint(roots);
            let mut v = H3Visitor::connect(&visitor, nat.inside_addr, host).await?;
            v.get(host, "/").await?;
            let before = lab.relay.stats().paths_added;
            nat.rebind(false).await;
            let mut after = Vec::new();
            for _ in 0..3 {
                after.push(
                    v.get(host, "/big")
                        .await
                        .map(|r| r.0)
                        .map_err(|e| e.to_string().chars().take(40).collect::<String>()),
                );
            }
            let added = lab.relay.stats().paths_added - before;
            let backend_peer = if host == "pub.test" {
                backend
                    .conns
                    .lock()
                    .unwrap()
                    .last()
                    .map(|c| c.remote_address().to_string())
                    .unwrap_or_default()
            } else {
                "n/a".into()
            };
            report.check(
            &format!("{host}: NAT rebinding followed, budget={budget}"),
            budget || (added == 1 && after.iter().all(|r| r.as_ref().is_ok_and(|s| *s == 200))),
            format!("paths_added={added} GETs after rebind {after:?} backend now sees {backend_peer} drop_budget={}{}", lab.relay.stats().drop_budget, if budget { " (informational)" } else { "" }),
        );

            // (b) rebinding to a tuple that never answers (stands in for a spoofed victim address).
            let nat = shim::Shim::start(lab.relay.addr).await;
            let visitor = visitor_endpoint(roots);
            let mut v = H3Visitor::connect(&visitor, nat.inside_addr, host).await?;
            v.get(host, "/").await?;
            let counters = nat.rebind(true).await;
            let _ = tokio::time::timeout(Duration::from_secs(4), v.get(host, "/big")).await;
            let sent = counters.sent_bytes.load(Ordering::Relaxed);
            let received = counters.received_bytes.load(Ordering::Relaxed);
            let ratio = if sent == 0 {
                0.0
            } else {
                received as f64 / sent as f64
            };
            println!(
                "    {host} black-hole trace (ms, > visitor->relay, < relay->visitor, bytes): {:?}",
                counters.trace.lock().unwrap()
            );
            let (out_count, largest) = {
                let trace = counters.trace.lock().unwrap();
                (
                    trace.iter().filter(|t| t.1 == '>').count(),
                    trace
                        .iter()
                        .filter(|t| t.1 == '<')
                        .map(|t| t.2)
                        .max()
                        .unwrap_or(0),
                )
            };
            report.check(
            &format!("{host}: unvalidated new tuple gets <= 3x, budget={budget}"),
            !budget || (sent > 0 && ratio <= 3.0),
            format!("Visitor->Relay from new tuple {sent} B in {out_count} datagrams, Relay->new tuple {received} B in {} datagrams (largest {largest} B), ratio over 4 s {ratio:.2}{}", counters.received_datagrams.load(Ordering::Relaxed), if budget { "" } else { " (backend alone: informational)" }),
        );
        }
    }
    Ok(())
}

async fn tunnel_migration(
    report: &mut Report,
    cert: &Cert,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== tunnel-migration: Endpoint changes network while associations are live ==");
    let backend = quinn_backend(cert, false, None).await;
    let lab = lab(LabOptions {
        services: HashMap::from([("pub.test".into(), backend.addr)]),
        quic_hostnames: vec!["pub.test"],
        ..Default::default()
    })
    .await;
    let endpoint = lab.endpoint.clone().unwrap();
    let visitor = visitor_endpoint(roots);
    let mut v = H3Visitor::connect(&visitor, lab.relay.addr, "pub.test").await?;
    v.get("pub.test", "/").await?;
    let before_conn = lab.relay.tunnel_connection().unwrap();
    let before = before_conn.remote_address();
    let quinn_before = lab.relay.stats().to_quinn;
    endpoint
        .endpoint
        .rebind(std::net::UdpSocket::bind("127.0.0.1:0")?)?;
    let mut after = Vec::new();
    for _ in 0..3 {
        after.push(
            v.get("pub.test", "/big")
                .await
                .map(|r| r.0)
                .map_err(|e| e.to_string()),
        );
    }
    let conn = lab.relay.tunnel_connection().unwrap();
    let stats = lab.relay.stats();
    report.check(
        "Tunnel connection migrates on the shared socket",
        conn.remote_address() != before && conn.stable_id() == before_conn.stable_id() && after.iter().all(|r| r.as_ref().is_ok_and(|s| *s == 200)) && stats.admitted == 1,
        format!("tunnel peer {before} -> {}; same Relay connection (stable_id {} == {}); GETs {after:?}; quinn-owned datagrams +{}", conn.remote_address(), conn.stable_id(), before_conn.stable_id(), stats.to_quinn - quinn_before),
    );
    Ok(())
}

async fn teardown(
    report: &mut Report,
    cert: &Cert,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<(), Error> {
    println!("\n== teardown: one association ends, then the Tunnel ends ==");
    let backend = quinn_backend(cert, false, None).await;
    let lab = lab(LabOptions {
        services: HashMap::from([("pub.test".into(), backend.addr)]),
        quic_hostnames: vec!["pub.test"],
        idle_timeout: Duration::from_millis(1500),
        ..Default::default()
    })
    .await;
    let endpoint = lab.endpoint.clone().unwrap();
    let va = visitor_endpoint(roots);
    let vb = visitor_endpoint(roots);
    let mut a = H3Visitor::connect(&va, lab.relay.addr, "pub.test").await?;
    let mut b = H3Visitor::connect(&vb, lab.relay.addr, "pub.test").await?;
    a.get("pub.test", "/").await?;
    b.get("pub.test", "/").await?;
    a.conn.close(0u32.into(), b"done");
    let mut b_ok = 0;
    for _ in 0..10 {
        if b.get("pub.test", "/").await.is_ok_and(|r| r.0 == 200) {
            b_ok += 1;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let relay_assocs = lab.relay.associations().len();
    let endpoint_assocs = endpoint.association_count();
    report.check(
        "closing one association leaves the other intact",
        b_ok == 10 && relay_assocs == 1 && endpoint_assocs == 1,
        format!("B GETs {b_ok}/10 while A retired; relay assocs={relay_assocs} endpoint assocs={endpoint_assocs}"),
    );
    endpoint.conn.close(0u32.into(), b"tunnel gone");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = b.get("pub.test", "/").await;
    let stats = lab.relay.stats();
    report.check(
        "Tunnel loss retires every association, no forwarding elsewhere",
        after.is_err() && lab.relay.associations().is_empty() && stats.retired == 2,
        format!(
            "B after tunnel loss: {:?}; retired={} drop_no_tunnel={} drop_unknown={}",
            after.map(|r| r.0).map_err(|e| e.to_string()),
            stats.retired,
            stats.drop_no_tunnel,
            stats.drop_unknown
        ),
    );
    Ok(())
}

async fn browser(
    report: &mut Report,
    cert: &Cert,
    caddy: Option<&lab::Caddy>,
    scratch: &std::path::Path,
) -> Result<(), Error> {
    println!("\n== browser: headless Chrome as a real HTTP/3 Visitor ==");
    let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    if !std::path::Path::new(chrome).exists() {
        println!("    Chrome not installed; skipped");
        return Ok(());
    }
    let backend = quinn_backend(cert, false, None).await;
    let mut services = HashMap::from([("pub.test".to_string(), backend.addr)]);
    let mut hosts = vec![("pub.test", "hello from quinn backend")];
    let mut spki = vec![spki_hash(&cert.der)];
    if let Some(c) = caddy {
        spki.push(spki_hash(&c.root));
        if let Ok(pem) = std::fs::read_to_string(
            scratch.join("caddy/data/pki/authorities/local/intermediate.crt"),
        ) {
            spki.push(spki_hash(&pem_der(&pem)));
        }
    }
    let spki = spki.join(",");
    if let Some(c) = caddy {
        services.insert("caddy.test".into(), c.addr);
        hosts.push(("caddy.test", "hello from caddy"));
    }
    let lab = lab(LabOptions {
        services,
        quic_hostnames: vec!["pub.test", "caddy.test"],
        ..Default::default()
    })
    .await;
    let port = lab.relay.addr.port();
    for (host, expect) in hosts {
        let before = lab.relay.stats().visitor_client_hello_datagrams.len();
        let profile = scratch.join(format!("chrome-{host}"));
        let mut command = std::process::Command::new(chrome);
        command.args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--enable-quic",
            &format!("--user-data-dir={}", profile.display()),
            &format!("--origin-to-force-quic-on={host}:{port}"),
            &format!("--host-resolver-rules=MAP {host} 127.0.0.1"),
            &format!("--ignore-certificate-errors-spki-list={spki}"),
            &format!("--log-net-log={}/netlog-{host}.json", scratch.display()),
            "--virtual-time-budget=5000",
            "--dump-dom",
            &format!("https://{host}:{port}/"),
        ]);
        let output = tokio::task::spawn_blocking(move || command.output()).await??;
        let dom = String::from_utf8_lossy(&output.stdout).to_string();
        println!(
            "    dom: {}",
            dom.chars().take(300).collect::<String>().replace('\n', " ")
        );
        let stats = lab.relay.stats();
        let hellos = &stats.visitor_client_hello_datagrams[before..];
        report.check(
            &format!("Chrome HTTP/3 via relay to {host}"),
            dom.contains(expect) && !hellos.is_empty(),
            format!(
                "dom contains {expect:?}: {}; Chrome ClientHello datagrams {hellos:?}",
                dom.contains(expect)
            ),
        );
    }
    let stats = lab.relay.stats();
    println!(
        "    Chrome: Initial sizes {:?}, backend Initial sizes {:?}, routed_by_tuple={} drop_ambiguous={} drop_unknown={}",
        stats.visitor_initial_sizes,
        stats.backend_initial_sizes,
        stats.routed_by_tuple,
        stats.drop_ambiguous,
        stats.drop_unknown
    );
    for line in lab
        .relay
        .stats()
        .log
        .iter()
        .filter(|l| l.contains("visitor"))
    {
        println!("    relay: {line}");
    }
    Ok(())
}

fn pem_der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap()
}

fn spki_hash(der: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    base64::engine::general_purpose::STANDARD
        .encode(sha2::Sha256::digest(cert.tbs_certificate.subject_pki.raw))
}
