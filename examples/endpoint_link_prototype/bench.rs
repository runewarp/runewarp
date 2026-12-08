//! PROTOTYPE (#464) lab backends and probes: TCP echo, TCP bulk sink/source, UDP echo, and the
//! clients that measure echo latency, UDP RTT/loss/jitter, goodput, UDP size and recovery.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::common::*;

pub async fn backend() -> Result<(), Error> {
    let echo = TcpListener::bind("0.0.0.0:7001").await?;
    let sink = TcpListener::bind("0.0.0.0:7002").await?;
    let udp = UdpSocket::bind("0.0.0.0:7003").await?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let _ = s.set_nodelay(true);
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = sink.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut mode = [0u8; 1];
                if s.read_exact(&mut mode).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 65536];
                if mode[0] == b'U' {
                    let mut total = 0u64;
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        total += n as u64;
                    }
                    let _ = s.write_all(&total.to_be_bytes()).await;
                } else {
                    while s.write_all(&buf).await.is_ok() {}
                }
            });
        }
    });
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, from) = udp.recv_from(&mut buf).await?;
        let _ = udp.send_to(&buf[..n], from).await;
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn stats_json(mut v: Vec<f64>) -> String {
    let n = v.len();
    let max = v.iter().cloned().fold(f64::NAN, f64::max);
    format!(
        "{{\"n\":{n},\"p50\":{:.2},\"p95\":{:.2},\"p99\":{:.2},\"max\":{:.2}}}",
        pct(&mut v, 50.0),
        pct(&mut v, 95.0),
        pct(&mut v, 99.0),
        max
    )
}

async fn echo_probe(addr: SocketAddr, until: Instant, interval: Duration) -> String {
    let mut rtts = Vec::new();
    let (mut fails, mut stalls, mut reconnects) = (0u32, 0u32, 0u32);
    let mut conn: Option<TcpStream> = None;
    let msg = [b'k'; 32];
    let mut back = [0u8; 32];
    while Instant::now() < until {
        let tick = Instant::now();
        if conn.is_none() {
            match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    conn = Some(s);
                    reconnects += 1;
                }
                _ => {
                    fails += 1;
                    tokio::time::sleep(interval).await;
                    continue;
                }
            }
        }
        let s = conn.as_mut().unwrap();
        let t = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), async {
            s.write_all(&msg).await?;
            s.read_exact(&mut back).await
        })
        .await;
        match r {
            Ok(Ok(_)) => {
                let ms = elapsed_ms(t);
                if ms > 1000.0 {
                    stalls += 1;
                }
                rtts.push(ms);
            }
            _ => {
                fails += 1;
                conn = None;
            }
        }
        if let Some(rest) = interval.checked_sub(tick.elapsed()) {
            tokio::time::sleep(rest).await;
        }
    }
    format!(
        "{{\"rtt\":{},\"fails\":{fails},\"stalls_over_1s\":{stalls},\"connects\":{reconnects}}}",
        stats_json(rtts)
    )
}

async fn udp_probe(addr: SocketAddr, until: Instant, size: usize, pps: u64) -> String {
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
    sock.connect(addr).await.unwrap();
    let sent_at: Arc<Mutex<HashMap<u32, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let rtts: Arc<Mutex<Vec<(u32, f64)>>> = Arc::new(Mutex::new(Vec::new()));
    let (s2, sa, rt) = (sock.clone(), sent_at.clone(), rtts.clone());
    let rx = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = s2.recv(&mut buf).await {
            if n < 4 {
                continue;
            }
            let seq = u32::from_be_bytes(buf[..4].try_into().unwrap());
            if let Some(t) = sa.lock().unwrap().get(&seq) {
                rt.lock().unwrap().push((seq, elapsed_ms(*t)));
            }
        }
    });
    let mut seq = 0u32;
    let mut payload = vec![0u8; size.max(4)];
    let gap = Duration::from_micros(1_000_000 / pps);
    let start = Instant::now();
    while Instant::now() < until {
        payload[..4].copy_from_slice(&seq.to_be_bytes());
        sent_at.lock().unwrap().insert(seq, Instant::now());
        let _ = sock.send(&payload).await;
        seq += 1;
        let next = start + gap * seq;
        tokio::time::sleep_until(next.into()).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    rx.abort();
    let mut got = rtts.lock().unwrap().clone();
    got.sort_by_key(|(s, _)| *s);
    got.dedup_by_key(|(s, _)| *s);
    let ms: Vec<f64> = got.iter().map(|(_, m)| *m).collect();
    let jitter = if ms.len() > 1 {
        ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (ms.len() - 1) as f64
    } else {
        f64::NAN
    };
    // Longest run of consecutive lost sequence numbers, as a stall in milliseconds.
    let mut longest_gap = 0u32;
    let mut prev: i64 = -1;
    for (s, _) in &got {
        longest_gap = longest_gap.max((*s as i64 - prev - 1) as u32);
        prev = *s as i64;
    }
    longest_gap = longest_gap.max((seq as i64 - prev - 1) as u32);
    format!(
        "{{\"sent\":{seq},\"received\":{},\"loss_pct\":{:.2},\"rtt\":{},\"jitter_ms\":{jitter:.2},\"longest_loss_run_ms\":{}}}",
        got.len(),
        100.0 * (1.0 - got.len() as f64 / seq.max(1) as f64),
        stats_json(ms),
        longest_gap as u64 * 1000 / pps
    )
}

async fn bulk(addr: SocketAddr, until: Instant, dir: &str) -> String {
    let start = Instant::now();
    let Ok(Ok(mut s)) =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
    else {
        return "{\"error\":\"connect\"}".into();
    };
    let buf = vec![0x5au8; 65536];
    let mut total = 0u64;
    if dir == "up" {
        if s.write_all(b"U").await.is_err() {
            return "{\"error\":\"write\"}".into();
        }
        while Instant::now() < until {
            match tokio::time::timeout(Duration::from_secs(5), s.write_all(&buf)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        let _ = s.shutdown().await;
        let mut t = [0u8; 8];
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut t)).await
        {
            total = u64::from_be_bytes(t);
        }
    } else {
        let _ = s.write_all(b"D").await;
        let mut rb = vec![0u8; 65536];
        while Instant::now() < until {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut rb)).await {
                Ok(Ok(n)) if n > 0 => total += n as u64,
                _ => break,
            }
        }
    }
    let secs = start.elapsed().as_secs_f64();
    format!(
        "{{\"bytes\":{total},\"secs\":{secs:.2},\"mbps\":{:.2}}}",
        total as f64 * 8.0 / secs / 1e6
    )
}

/// `probe [--echo A] [--udp A] [--bulk A] [--secs N] [--dir up|down] [--udp-size N] [--udp-pps N]`
pub async fn probe(args: &[String]) -> Result<(), Error> {
    let secs: u64 = arg(args, "--secs")
        .map(|s| s.parse().unwrap())
        .unwrap_or(20);
    let until = Instant::now() + Duration::from_secs(secs);
    let dir = arg(args, "--dir").unwrap_or("up".into());
    let size: usize = arg(args, "--udp-size")
        .map(|s| s.parse().unwrap())
        .unwrap_or(200);
    let pps: u64 = arg(args, "--udp-pps")
        .map(|s| s.parse().unwrap())
        .unwrap_or(50);
    let echo = arg(args, "--echo").map(|a| {
        tokio::spawn(echo_probe(
            a.parse().unwrap(),
            until,
            Duration::from_millis(50),
        ))
    });
    let udp =
        arg(args, "--udp").map(|a| tokio::spawn(udp_probe(a.parse().unwrap(), until, size, pps)));
    let bulk_t = arg(args, "--bulk").map(|a| {
        let d = dir.clone();
        tokio::spawn(async move { bulk(a.parse().unwrap(), until, &d).await })
    });
    let mut parts = Vec::new();
    if let Some(h) = echo {
        parts.push(format!("\"echo\":{}", h.await?));
    }
    if let Some(h) = udp {
        parts.push(format!("\"udp\":{}", h.await?));
    }
    if let Some(h) = bulk_t {
        parts.push(format!("\"bulk\":{}", h.await?));
    }
    println!("{{{}}}", parts.join(","));
    Ok(())
}

/// `udpmax A`: largest UDP payload that round-trips through `A`, by binary search.
pub async fn udpmax(args: &[String]) -> Result<(), Error> {
    let addr: SocketAddr = args[0].parse()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(addr).await?;
    let mut buf = vec![0u8; 65536];
    let mut tries = 0u32;
    async fn rt(sock: &UdpSocket, n: usize, buf: &mut [u8], tries: &mut u32) -> bool {
        for _ in 0..3 {
            *tries += 1;
            let mut p = vec![0u8; n];
            p[..4.min(n)].copy_from_slice(&tries.to_be_bytes()[..4.min(n)]);
            let _ = sock.send(&p).await;
            let deadline = Instant::now() + Duration::from_millis(400);
            while let Ok(Ok(m)) = tokio::time::timeout_at(deadline.into(), sock.recv(buf)).await {
                if m == n && buf[..4.min(n)] == tries.to_be_bytes()[..4.min(n)] {
                    return true;
                }
            }
        }
        false
    }
    // Warm the flow first (the first datagrams may race the flow header).
    for _ in 0..5 {
        if rt(&sock, 100, &mut buf, &mut tries).await {
            break;
        }
    }
    let ok1200 = rt(&sock, 1200, &mut buf, &mut tries).await;
    let (mut lo, mut hi) = (1usize, 1473usize);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if rt(&sock, mid, &mut buf, &mut tries).await {
            lo = mid
        } else {
            hi = mid
        }
    }
    println!("{{\"max_udp_payload\":{lo},\"ok_1200\":{ok1200}}}");
    Ok(())
}

/// `once A`: one TCP echo round trip, reporting how it ended.
pub async fn once(args: &[String]) -> Result<(), Error> {
    let addr: SocketAddr = args[0].parse()?;
    let t = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(10), async {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(b"ping").await?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(())
    })
    .await;
    let outcome = match r {
        Ok(Ok(())) => "ok".to_string(),
        Ok(Err(e)) => format!("error: {}", e.kind()),
        Err(_) => "timeout".into(),
    };
    println!("{{\"outcome\":\"{outcome}\",\"ms\":{:.0}}}", elapsed_ms(t));
    Ok(())
}

/// `recovery --echo A --udp A --bulk A --secs N`: long-lived flows plus a fresh-connection canary,
/// logging each outcome with a timestamp so the harness can line them up with the disruption.
pub async fn recovery(args: &[String]) -> Result<(), Error> {
    let secs: u64 = arg(args, "--secs")
        .map(|s| s.parse().unwrap())
        .unwrap_or(60);
    let until = Instant::now() + Duration::from_secs(secs);
    let echo: SocketAddr = arg(args, "--echo").unwrap().parse()?;
    let udp: SocketAddr = arg(args, "--udp").unwrap().parse()?;
    let bulk_addr: Option<SocketAddr> = arg(args, "--bulk").map(|a| a.parse().unwrap());

    // Long-lived TCP echo flow: never reconnects, so a break is visible.
    let long = tokio::spawn(async move {
        let mut s = match TcpStream::connect(echo).await {
            Ok(s) => s,
            Err(e) => return println!("{} R long_tcp connect_error {e}", now_ms()),
        };
        let _ = s.set_nodelay(true);
        let mut b = [0u8; 8];
        while Instant::now() < until {
            let t = Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(3), async {
                s.write_all(b"longtcp!").await?;
                s.read_exact(&mut b).await
            })
            .await;
            match r {
                Ok(Ok(_)) => println!("{} R long_tcp ok {:.1}", now_ms(), elapsed_ms(t)),
                Ok(Err(e)) => {
                    println!("{} R long_tcp error {}", now_ms(), e.kind());
                    return;
                }
                Err(_) => println!("{} R long_tcp timeout", now_ms()),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    // Long-lived UDP flow: one source port for the whole run.
    let udp_t = tokio::spawn(async move {
        let sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        sock.connect(udp).await.unwrap();
        let mut b = [0u8; 2048];
        let mut seq = 0u32;
        while Instant::now() < until {
            seq += 1;
            let t = Instant::now();
            let _ = sock.send(&seq.to_be_bytes()).await;
            let deadline = Instant::now() + Duration::from_millis(1000);
            let mut ok = false;
            while let Ok(Ok(n)) = tokio::time::timeout_at(deadline.into(), sock.recv(&mut b)).await
            {
                if n == 4 && b[..4] == seq.to_be_bytes() {
                    ok = true;
                    break;
                }
            }
            if ok {
                println!("{} R long_udp ok {:.1}", now_ms(), elapsed_ms(t));
            } else {
                println!("{} R long_udp lost", now_ms());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    // Fresh-connection canary every 500 ms.
    let canary = tokio::spawn(async move {
        while Instant::now() < until {
            let t = Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(3), async {
                let mut s = TcpStream::connect(echo).await?;
                s.write_all(b"canary").await?;
                let mut b = [0u8; 6];
                s.read_exact(&mut b).await
            })
            .await;
            match r {
                Ok(Ok(_)) => println!("{} R canary ok {:.1}", now_ms(), elapsed_ms(t)),
                Ok(Err(e)) => println!("{} R canary error {}", now_ms(), e.kind()),
                Err(_) => println!("{} R canary timeout", now_ms()),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    // Long bulk transfer, logging progress every second.
    let bulk_t = bulk_addr.map(|a| {
        tokio::spawn(async move {
            let Ok(mut s) = TcpStream::connect(a).await else {
                return;
            };
            let _ = s.write_all(b"D").await;
            let mut rb = vec![0u8; 65536];
            let mut total = 0u64;
            let mut last = Instant::now();
            while Instant::now() < until {
                match tokio::time::timeout(Duration::from_secs(1), s.read(&mut rb)).await {
                    Ok(Ok(n)) if n > 0 => total += n as u64,
                    Ok(Ok(_)) => {
                        println!("{} R bulk eof {total}", now_ms());
                        return;
                    }
                    Ok(Err(e)) => {
                        println!("{} R bulk error {} {total}", now_ms(), e.kind());
                        return;
                    }
                    Err(_) => {}
                }
                if last.elapsed() >= Duration::from_secs(1) {
                    println!("{} R bulk progress {total}", now_ms());
                    last = Instant::now();
                }
            }
        })
    });
    let _ = tokio::join!(long, udp_t, canary);
    if let Some(b) = bulk_t {
        b.abort();
    }
    Ok(())
}
