//! What bounds a link, a Forward and a process, and what ends flows.

use super::*;
use crate::endpoint::peer::{FlowError, MAX_CONVERSATIONS, MAX_FLOWS, REFUSED};

/// How long an idle link or conversation lasts in these tests, for 60 seconds in production.
const IDLE: Duration = Duration::from_millis(400);

struct Site {
    relay: Harness,
    host: Node,
    caller: Node,
    host_key: GeneratedEndpointIdentity,
}

impl Site {
    /// A host serving `ssh` and `udp` on `backend`s, and a caller, with `caller` and `host` setups
    /// beyond the Services.
    async fn new(ssh: SocketAddr, udp: SocketAddr, caller: Setup, host: Setup) -> Self {
        let (caller_key, host_key) = (key(), key());
        let relay = relay(&[&host_key], &[&caller_key]);
        let mut host = Node::with(
            &host_key,
            Setup {
                services: vec![
                    service("ssh", Some(ssh), None, &[]),
                    service("udp", None, Some(udp), &[]),
                ],
                ..host
            },
        );
        host.join(&relay, "a.test", PEER).await;
        let mut caller = Node::with(&caller_key, caller);
        caller.join(&relay, "a.test", NONE).await;
        Self {
            relay,
            host,
            caller,
            host_key,
        }
    }
}

fn idle() -> Setup {
    Setup {
        timing: PeerTiming {
            checks: QUICK,
            idle: IDLE,
        },
        ..Setup::default()
    }
}

async fn until(what: &str, condition: impl Fn() -> bool) {
    timeout(STEP, async {
        while !condition() {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test]
async fn a_link_carries_at_most_256_flows_and_takes_more_as_they_end() {
    let ssh = TcpBackend::start(b"").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let site = Site::new(ssh.address, udp.address, Setup::default(), Setup::default()).await;
    let link = site.caller.link(&site.host_key).await.expect("the link");
    let mut flows = Vec::new();
    // In batches, so that the backend's listen backlog (128 on macOS) never overflows.
    for batch in 1..=MAX_FLOWS / 32 {
        for _ in 0..32 {
            flows.push(link.open_tcp("ssh").await.expect("a flow"));
        }
        until("the batch reaches the backend", || {
            ssh.accepted() == batch * 32
        })
        .await;
    }
    assert!(matches!(link.open_tcp("ssh").await, Err(FlowError::Busy)));
    // A caller that skips its own limit is refused by the host.
    let mut site = site;
    let hosted = site.host.hosted().await;
    assert!(link.open_stream().await);
    until("the host refuses it", || {
        site.host.counters.refused(Refusal::Busy) == 1
    })
    .await;
    assert_eq!(hosted.open_flows(), MAX_FLOWS);

    // Once one ends on both sides, another may start at once.
    drop(flows.pop());
    until("the host lets it go", || {
        hosted.open_flows() == MAX_FLOWS - 1
    })
    .await;
    let another = timeout(BRIEF, link.open_tcp("ssh"))
        .await
        .expect("credit is there")
        .expect("a flow");
    until("it reaches the backend", || ssh.accepted() == MAX_FLOWS + 1).await;
    drop(another);
    // The shared endpoint kept up with every packet.
    assert_eq!(site.caller.endpoint.overrun(), 0);
    assert_eq!(site.host.endpoint.overrun(), 0);
}

#[tokio::test]
async fn a_udp_forward_holds_at_most_64_conversations_until_they_go_idle() {
    let ssh = TcpBackend::start(b"").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    // Long enough to set up every conversation before the first goes idle.
    let setup = || Setup {
        timing: PeerTiming {
            checks: QUICK,
            idle: Duration::from_secs(3),
        },
        ..Setup::default()
    };
    let site = Site::new(ssh.address, udp.address, setup(), setup()).await;
    let forward = site.caller.forward_udp(&site.host_key, "udp").await;
    let mut conversing = tokio::task::JoinSet::new();
    for index in 0..MAX_CONVERSATIONS {
        let forward = forward.address();
        conversing.spawn(async move {
            let client = UdpClient::new(forward).await;
            let sent = message(index as u8, 8);
            assert_eq!(client.exchange(&sent).await, sent);
            client
        });
    }
    let _clients = conversing.join_all().await;
    assert_eq!(forward.conversations(), MAX_CONVERSATIONS);

    let late = UdpClient::new(forward.address()).await;
    late.send(b"one too many").await;
    assert_eq!(late.reply(BRIEF).await, None);
    assert_eq!(site.caller.counters.refused(Refusal::Busy), 1);

    // Idle conversations make room.
    sleep(Duration::from_secs(3)).await;
    until("idle conversations end", || forward.conversations() == 0).await;
    assert_eq!(late.exchange(b"now").await, b"now");
}

#[tokio::test]
async fn a_forward_without_a_descriptor_closes_new_connections_until_one_returns() {
    let ssh = TcpBackend::start(b"ssh:").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    // The listener and one connection.
    let caller = Setup {
        descriptors: 2,
        ..Setup::default()
    };
    let site = Site::new(ssh.address, udp.address, caller, Setup::default()).await;
    let forward = site.caller.forward_tcp(&site.host_key, "ssh").await;
    let held = tokio::net::TcpStream::connect(forward.address())
        .await
        .expect("connected");
    until("the first reaches the backend", || ssh.accepted() == 1).await;

    assert!(tcp_exchange(forward.address(), b"second").await.is_err());
    assert_eq!(site.caller.counters.refused(Refusal::Busy), 1);
    assert_eq!(ssh.accepted(), 1);

    drop(held);
    timeout(STEP, async {
        loop {
            if let Ok(answer) = tcp_exchange(forward.address(), b"third").await {
                return answer;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map(|answer| assert_eq!(answer, b"ssh:third"))
    .expect("a descriptor returns");
}

#[tokio::test]
async fn a_host_without_a_descriptor_refuses_flows_until_one_returns() {
    let ssh = TcpBackend::start(b"ssh:").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let host = Setup {
        descriptors: 1,
        ..Setup::default()
    };
    let site = Site::new(ssh.address, udp.address, Setup::default(), host).await;
    let link = site.caller.link(&site.host_key).await.expect("the link");
    let first = link.open_tcp("ssh").await.expect("a flow");
    until("the first reaches the backend", || ssh.accepted() == 1).await;

    let second = link.open_tcp("ssh").await.expect("a flow");
    assert_eq!(second.reset_code().await, Some(REFUSED));
    assert_eq!(site.host.counters.refused(Refusal::Busy), 1);

    drop(first);
    let forward = site.caller.forward_tcp(&site.host_key, "ssh").await;
    timeout(STEP, async {
        loop {
            if let Ok(answer) = tcp_exchange(forward.address(), b"third").await
                && answer == b"ssh:third"
            {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a descriptor returns");
}

#[tokio::test]
async fn closing_a_forward_ends_its_connections_and_frees_the_link() {
    let ssh = TcpBackend::start(b"").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let site = Site::new(ssh.address, udp.address, Setup::default(), Setup::default()).await;
    let forward = site.caller.forward_tcp(&site.host_key, "ssh").await;
    let mut held = tokio::net::TcpStream::connect(forward.address())
        .await
        .expect("connected");
    until("it reaches the backend", || ssh.accepted() == 1).await;
    let link = site.caller.link(&site.host_key).await.expect("the link");
    assert_eq!(link.open_flows(), 1);

    let address = forward.address();
    drop(forward);
    let mut rest = Vec::new();
    let _ = timeout(STEP, held.read_to_end(&mut rest))
        .await
        .expect("the connection ends");
    until("the flow ends", || link.open_flows() == 0).await;
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
    assert_eq!(site.caller.descriptors.available_permits(), 1_024);
}

#[tokio::test]
async fn an_empty_link_ends_after_its_idle_time_and_a_busy_one_does_not() {
    let ssh = TcpBackend::start(b"").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let mut site = Site::new(ssh.address, udp.address, idle(), idle()).await;
    let link = site.caller.link(&site.host_key).await.expect("the link");
    let hosted = site.host.hosted().await;
    let flow = link.open_tcp("ssh").await.expect("a flow");
    sleep(IDLE * 3).await;
    assert_eq!(link.health(), Health::Ready);

    let ended = Instant::now();
    drop(flow);
    timeout(STEP, link.retired()).await.expect("idle link ends");
    timeout(STEP, hosted.retired()).await.expect("on both ends");
    assert!(ended.elapsed() >= IDLE);

    // Only a new flow sets up another.
    let again = site.caller.link(&site.host_key).await.expect("a new link");
    assert_eq!(again.health(), Health::Ready);
}

#[tokio::test]
async fn losing_the_tunnel_ends_every_flow_and_only_a_new_one_redials() {
    let ssh = TcpBackend::start(b"ssh:").await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let mut site = Site::new(ssh.address, udp.address, Setup::default(), Setup::default()).await;
    let forward = site.caller.forward_tcp(&site.host_key, "ssh").await;
    let mut held = tokio::net::TcpStream::connect(forward.address())
        .await
        .expect("connected");
    until("it reaches the backend", || ssh.accepted() == 1).await;
    let link = site.caller.link(&site.host_key).await.expect("the link");
    let _first = site.host.hosted().await;

    site.host.leave(&site.relay);
    timeout(STEP, link.retired()).await.expect("the link ends");
    let mut rest = Vec::new();
    let _ = timeout(STEP, held.read_to_end(&mut rest))
        .await
        .expect("the connection ends");

    site.host.join(&site.relay, "a.test", PEER).await;
    assert!(timeout(BRIEF, site.host.hosted.recv()).await.is_err());
    let answer = tcp_exchange(forward.address(), b"again")
        .await
        .expect("a new flow on a new link");
    assert_eq!(answer, b"ssh:again");
    assert_eq!(ssh.accepted(), 2);
}
