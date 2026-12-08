//! PROTOTYPE Tunnel carrier: a real HTTP/3 WebTransport session on the Tunnel QUIC connection,
//! built like `src/tunnel` (Extended CONNECT, Draft07, one session, H3 datagrams). Visitor QUIC
//! rides H3 datagrams on the session; association control and TCP Visitors ride WT bidi streams
//! the Relay opens.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use h3_datagram::datagram_handler::{
    DatagramReader, DatagramSender, HandleDatagramsExt, SendDatagramError,
};
use tokio::io::{AsyncRead, AsyncWrite};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
type Sender = DatagramSender<h3_quinn::datagram::SendDatagramHandler, Bytes>;
pub type Reader = DatagramReader<h3_quinn::datagram::RecvDatagramHandler>;
pub type ControlWrite = Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>;
pub type ControlRead = Box<dyn AsyncRead + Send + Unpin>;
pub type ServerSession = h3_webtransport::server::WebTransportSession<h3_quinn::Connection, Bytes>;
pub type ClientSession =
    h3_webtransport::client::WebTransportSession<h3_quinn::BidiStream<Bytes>, Bytes>;

pub const SESSION_PATH: &str = "/.well-known/runewarp/tunnel";

pub enum Side {
    Relay(Arc<ServerSession>),
    Endpoint(Arc<ClientSession>, tokio::task::JoinHandle<()>),
}

pub struct Carrier {
    pub conn: quinn::Connection,
    sender: Mutex<Sender>,
    pub side: Side,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        if let Side::Endpoint(_, driver) = &self.side {
            driver.abort();
        }
    }
}

pub enum Sent {
    Ok,
    TooLarge,
    Other,
}

impl Carrier {
    /// Send one H3 datagram on the session; h3 prepends the Quarter Stream ID.
    pub fn send(&self, payload: Vec<u8>) -> Sent {
        match self
            .sender
            .lock()
            .unwrap()
            .send_datagram(Bytes::from(payload))
        {
            Ok(()) => Sent::Ok,
            Err(SendDatagramError::TooLarge { .. }) => Sent::TooLarge,
            Err(_) => Sent::Other,
        }
    }

    /// QUIC DATAGRAM payload ceiling, including the 1-byte Quarter Stream ID.
    pub fn ceiling(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Relay only: open a WT bidi stream to the Endpoint.
    pub async fn open_stream(
        &self,
    ) -> Result<(ControlRead, Box<dyn AsyncWrite + Send + Unpin>), Error> {
        let Side::Relay(session) = &self.side else {
            return Err("only the Relay opens streams".into());
        };
        let stream = session.open_bi(session.session_id()).await?;
        let (r, w) = tokio::io::split(stream);
        Ok((Box::new(r), Box::new(w)))
    }
}

pub struct Established {
    pub carrier: Arc<Carrier>,
    pub reader: Reader,
    pub control_write: ControlWrite,
    pub control_read: ControlRead,
}

/// Relay side: accept the Endpoint's WebTransport CONNECT and open the control stream.
pub async fn accept(conn: quinn::Connection) -> Result<Established, Error> {
    let mut h3 = h3::server::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let resolver = h3
        .accept()
        .await?
        .ok_or("connection closed before CONNECT")?;
    let (request, stream) = resolver.resolve_request().await?;
    if request.uri().path() != SESSION_PATH {
        return Err(format!("unexpected CONNECT path {}", request.uri().path()).into());
    }
    let session = Arc::new(ServerSession::accept(request, stream, h3).await?);
    let sender = session.datagram_sender();
    let reader = session.datagram_reader();
    // Keep the session's inbound side polled; the Endpoint never opens streams.
    let keeper = session.clone();
    tokio::spawn(async move { while let Ok(Some(_)) = keeper.accept_bi().await {} });
    let carrier = Arc::new(Carrier {
        conn,
        sender: Mutex::new(sender),
        side: Side::Relay(session),
    });
    let (control_read, mut control_write) = carrier.open_stream().await?;
    use tokio::io::AsyncWriteExt;
    control_write.write_all(b"HELLO\n").await?;
    Ok(Established {
        carrier,
        reader,
        control_write: Arc::new(tokio::sync::Mutex::new(control_write)),
        control_read,
    })
}

/// Endpoint side: SETTINGS, WebTransport CONNECT, then accept the Relay's control stream.
/// Returns the session too, so the caller can accept further (TCP) streams.
pub async fn connect(
    conn: quinn::Connection,
    relay_hostname: &str,
) -> Result<(Established, Arc<ClientSession>), Error> {
    let (driver, send_request) = h3::client::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    // The CONNECT is the first client-initiated bidi stream, so the session is stream 0.
    let session_stream = h3::quic::StreamId::try_from(0u64).unwrap();
    let sender = driver.get_datagram_sender(session_stream);
    let reader = driver.get_datagram_reader();
    let (mut driver, mut client) = h3_webtransport::client::new(
        driver,
        send_request,
        h3_webtransport::client::Limits::default(),
    );
    let driver = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{relay_hostname}{SESSION_PATH}"))
        .body(())?;
    let session = Arc::new(client.connect(request).await?);
    let session_id: h3::quic::StreamId = session.session_id().into();
    if session_id != session_stream {
        return Err(format!("session on stream {session_id:?}, expected 0").into());
    }
    let control = session.accept_bi().await.ok_or("no control stream")?;
    let (control_read, control_write) = tokio::io::split(control);
    let carrier = Arc::new(Carrier {
        conn,
        sender: Mutex::new(sender),
        side: Side::Endpoint(session.clone(), driver),
    });
    Ok((
        Established {
            carrier,
            reader,
            control_write: Arc::new(tokio::sync::Mutex::new(Box::new(control_write))),
            control_read: Box::new(control_read),
        },
        session,
    ))
}
