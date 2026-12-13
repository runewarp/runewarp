use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};

use prometheus_client::metrics::counter::Counter;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, copy};
use tokio::net::TcpStream;

use crate::metrics::CountedIo;

/// Byte counters at the TCP socket of a proxied stream; `None` leaves a direction uncounted.
#[derive(Clone, Debug, Default)]
pub(crate) struct TcpByteCounters {
    pub(crate) read: Option<Counter>,
    pub(crate) written: Option<Counter>,
}

/// Forward one TCP connection over one Tunnel stream until both directions end.
///
/// - A direction whose source reaches EOF ends its destination with FIN; the other direction
///   keeps running.
/// - A direction whose destination stops accepting bytes (STOP_SENDING, broken pipe) ends like
///   a half-close: the other direction keeps running, so a response already in flight still
///   reaches its peer.
/// - A direction whose source fails (a Tunnel stream reset, a TCP error or connection loss)
///   breaks the stream: the other direction is dropped at once, which resets an unfinished
///   Tunnel send half and closes the TCP socket, releasing the stream's resources.
///
/// - `tunnel_closed` resolving (the Tunnel connection ended) breaks the stream the same way,
///   even when the only direction left is waiting on an idle TCP peer.
///
/// Returns an error when either direction failed.
pub(crate) async fn proxy_tcp_over_tunnel<R, W, C>(
    tcp_stream: TcpStream,
    initial_bytes: Vec<u8>,
    tunnel_send: W,
    tunnel_recv: R,
    tcp_bytes: TcpByteCounters,
    tunnel_closed: C,
) -> io::Result<()>
where
    R: AsyncRead + Send + Unpin,
    W: AsyncWrite + Send + Unpin,
    C: Future<Output = ()> + Send,
{
    let (tcp_reader, tcp_writer) = tcp_stream.into_split();
    let tcp_reader = CountedIo::new(tcp_reader, tcp_bytes.read, None);
    let tcp_writer = CountedIo::new(tcp_writer, None, tcp_bytes.written);
    proxy_halves_over_tunnel(
        tcp_reader,
        tcp_writer,
        initial_bytes,
        tunnel_send,
        tunnel_recv,
        tunnel_closed,
    )
    .await
}

/// [`proxy_tcp_over_tunnel`] for any byte stream given as its two halves, such as stdio.
pub(crate) async fn proxy_halves_over_tunnel<SR, SW, R, W, C>(
    tcp_reader: SR,
    tcp_writer: SW,
    initial_bytes: Vec<u8>,
    mut tunnel_send: W,
    tunnel_recv: R,
    tunnel_closed: C,
) -> io::Result<()>
where
    SR: AsyncRead + Send + Unpin,
    SW: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
    W: AsyncWrite + Send + Unpin,
    C: Future<Output = ()> + Send,
{
    let tcp_reader = ReadFailure::new(tcp_reader);
    // Each direction owns its halves, so a direction that ends releases them at once.
    let to_tunnel = async move {
        let initial = async {
            tunnel_send.write_all(&initial_bytes).await?;
            tunnel_send.flush().await
        };
        if let Err(error) = initial.await {
            return DirectionEnd::WriteFailed(error);
        }
        forward(tcp_reader, tunnel_send).await
    };
    let to_tcp = forward(ReadFailure::new(tunnel_recv), tcp_writer);
    let proxied = async {
        let (mut to_tunnel, mut to_tcp) = (pin!(to_tunnel), pin!(to_tcp));
        let (first, rest): (_, Pin<&mut (dyn Future<Output = DirectionEnd> + Send)>) = tokio::select! {
            end = &mut to_tunnel => (end, to_tcp),
            end = &mut to_tcp => (end, to_tunnel),
        };
        match first {
            // Returning drops the other direction.
            DirectionEnd::ReadFailed(error) => Err(error),
            DirectionEnd::WriteFailed(error) => {
                let _ = rest.await;
                Err(error)
            }
            DirectionEnd::Finished => rest.await.into_result(),
        }
    };
    tokio::select! {
        biased;
        result = proxied => result,
        () = tunnel_closed => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "Tunnel connection closed",
        )),
    }
}

/// How one forwarding direction ended.
enum DirectionEnd {
    /// The source reached EOF and the destination ended with FIN.
    Finished,
    /// The destination stopped accepting bytes.
    WriteFailed(io::Error),
    /// The source failed.
    ReadFailed(io::Error),
}

impl DirectionEnd {
    fn into_result(self) -> io::Result<()> {
        match self {
            Self::Finished => Ok(()),
            Self::WriteFailed(error) | Self::ReadFailed(error) => Err(error),
        }
    }
}

/// Copy `reader` to `writer` until EOF, then end `writer` with FIN.
async fn forward<R, W>(mut reader: ReadFailure<R>, mut writer: W) -> DirectionEnd
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match copy(&mut reader, &mut writer).await {
        Ok(_) => match writer.shutdown().await {
            Ok(()) => DirectionEnd::Finished,
            Err(error) => DirectionEnd::WriteFailed(error),
        },
        Err(error) if reader.failed => DirectionEnd::ReadFailed(error),
        Err(error) => DirectionEnd::WriteFailed(error),
    }
}

/// Reader that remembers whether it failed, telling a failed source apart from a failed
/// destination after `copy` returns one error for both.
struct ReadFailure<R> {
    inner: R,
    failed: bool,
}

impl<R> ReadFailure<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            failed: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ReadFailure<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_read(context, buffer);
        if let Poll::Ready(Err(_)) = poll {
            self.failed = true;
        }
        poll
    }
}

#[cfg(test)]
mod tests {
    use super::proxy_tcp_over_tunnel;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    /// A Tunnel receive half that stays idle until `reset` fires, then fails like a QUIC
    /// stream reset or a lost connection.
    struct ResettableTunnelRecv(oneshot::Receiver<()>);

    impl AsyncRead for ResettableTunnelRecv {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match Pin::new(&mut self.0).poll(context) {
                Poll::Ready(_) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    async fn proxied_socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let peer = TcpStream::connect(listener.local_addr().expect("address"))
            .await
            .expect("peer connects");
        let (tcp, _) = listener.accept().await.expect("proxy socket");
        (peer, tcp)
    }

    #[tokio::test]
    async fn tunnel_read_failure_cancels_the_idle_tcp_direction() {
        let (mut visitor, tcp) = proxied_socket_pair().await;
        let (reset, reset_signal) = oneshot::channel();
        let (tunnel_send, mut tunnel_peer) = duplex(64);
        let proxy = tokio::spawn(proxy_tcp_over_tunnel(
            tcp,
            Vec::new(),
            tunnel_send,
            ResettableTunnelRecv(reset_signal),
            Default::default(),
            std::future::pending(),
        ));
        reset.send(()).expect("proxy holds the Tunnel receive half");
        // The Visitor keeps its socket open and idle.
        let result = timeout(Duration::from_secs(2), proxy)
            .await
            .expect("a failed Tunnel read ends the proxy promptly")
            .expect("proxy task");
        assert!(result.is_err());
        let mut rest = Vec::new();
        timeout(Duration::from_secs(2), tunnel_peer.read_to_end(&mut rest))
            .await
            .expect("the cancelled direction releases its Tunnel send half")
            .expect("Tunnel peer reads");
        let _ = timeout(Duration::from_secs(2), visitor.read(&mut [0_u8; 1]))
            .await
            .expect("the Visitor socket closes");
    }

    #[tokio::test]
    async fn tcp_read_failure_cancels_the_idle_tunnel_direction() {
        let (visitor, tcp) = proxied_socket_pair().await;
        let (_reset, reset_signal) = oneshot::channel::<()>();
        let (tunnel_send, mut tunnel_peer) = duplex(64);
        let proxy = tokio::spawn(proxy_tcp_over_tunnel(
            tcp,
            Vec::new(),
            tunnel_send,
            ResettableTunnelRecv(reset_signal),
            Default::default(),
            std::future::pending(),
        ));
        // Closing with zero linger resets the TCP connection.
        visitor.set_zero_linger().expect("linger");
        drop(visitor);
        // The Tunnel peer keeps its receive direction open and idle.
        let result = timeout(Duration::from_secs(2), proxy)
            .await
            .expect("a failed TCP read ends the proxy promptly")
            .expect("proxy task");
        assert!(result.is_err());
        let mut rest = Vec::new();
        let _ = timeout(Duration::from_secs(2), tunnel_peer.read_to_end(&mut rest))
            .await
            .expect("the Tunnel send half is released");
    }

    /// A Tunnel send half whose peer stopped reading. It reports when it is dropped.
    struct StoppedTunnelSend(Option<oneshot::Sender<()>>);

    impl AsyncWrite for StoppedTunnelSend {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for StoppedTunnelSend {
        fn drop(&mut self) {
            if let Some(dropped) = self.0.take() {
                let _ = dropped.send(());
            }
        }
    }

    #[tokio::test]
    async fn failed_direction_releases_its_halves_while_the_response_continues() {
        let (mut visitor, tcp) = proxied_socket_pair().await;
        let (dropped, send_dropped) = oneshot::channel();
        let (mut response_writer, tunnel_recv) = duplex(64);
        let proxy = tokio::spawn(proxy_tcp_over_tunnel(
            tcp,
            b"request".to_vec(),
            StoppedTunnelSend(Some(dropped)),
            tunnel_recv,
            Default::default(),
            std::future::pending(),
        ));
        timeout(Duration::from_secs(2), send_dropped)
            .await
            .expect("the failed direction drops its Tunnel send half at once")
            .expect("drop signal");
        response_writer
            .write_all(b"response")
            .await
            .expect("response still flows");
        drop(response_writer);
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), visitor.read_to_end(&mut response))
            .await
            .expect("response reaches FIN")
            .expect("Visitor reads");
        assert_eq!(response, b"response");
        assert!(proxy.await.expect("proxy task").is_err());
    }

    #[tokio::test]
    async fn finished_direction_keeps_the_other_open() {
        let (mut visitor, tcp) = proxied_socket_pair().await;
        let (tunnel_send, mut tunnel_peer) = duplex(64);
        let (mut response_writer, tunnel_recv) = duplex(64);
        let proxy = tokio::spawn(proxy_tcp_over_tunnel(
            tcp,
            b"request".to_vec(),
            tunnel_send,
            tunnel_recv,
            Default::default(),
            std::future::pending(),
        ));
        visitor.shutdown().await.expect("Visitor half-closes");
        let mut request = Vec::new();
        timeout(
            Duration::from_secs(2),
            tunnel_peer.read_to_end(&mut request),
        )
        .await
        .expect("request reaches FIN")
        .expect("Tunnel peer reads");
        assert_eq!(request, b"request");
        response_writer
            .write_all(b"response")
            .await
            .expect("response sent");
        drop(response_writer);
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), visitor.read_to_end(&mut response))
            .await
            .expect("response reaches FIN")
            .expect("Visitor reads");
        assert_eq!(response, b"response");
        assert!(proxy.await.expect("proxy task").is_ok());
    }

    #[tokio::test]
    async fn failed_tunnel_write_preserves_the_response_in_flight() {
        timeout(Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
            let mut visitor = TcpStream::connect(listener.local_addr().expect("address"))
                .await
                .expect("Visitor connects");
            let (tcp, _) = listener.accept().await.expect("proxy socket");
            let (tunnel_send, stopped_reader) = duplex(8);
            drop(stopped_reader);
            let (mut response_writer, tunnel_recv) = duplex(8);
            let response = vec![b'r'; 64 * 1024];
            let expected = response.clone();
            let proxy = tokio::spawn(proxy_tcp_over_tunnel(
                tcp,
                b"request".to_vec(),
                tunnel_send,
                tunnel_recv,
                Default::default(),
                std::future::pending(),
            ));
            let sends_response = async move {
                response_writer.write_all(&response).await?;
                response_writer.shutdown().await
            };
            let mut received = Vec::new();
            let (sent, read) = tokio::join!(sends_response, visitor.read_to_end(&mut received),);
            read.expect("Visitor reads to FIN");
            assert!(
                received == expected,
                "the failed request must not cancel the response"
            );
            sent.expect("the whole response is sent");
            assert!(proxy.await.expect("proxy task").is_err());
        })
        .await
        .expect("proxy directions finish promptly");
    }
}
