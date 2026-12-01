//! The fixed TLS `unrecognized_name(112)` alert. The Relay sends it when no Tunnel owns a
//! Public hostname, and the Endpoint sends it into the Tunnel stream when no Service matches,
//! so a Visitor sees the same bytes for both rejections.

use std::pin::Pin;
use std::task::Poll;

use tokio::io::AsyncWrite;

/// Fatal TLS `unrecognized_name(112)` alert record (RFC 6066 §3): content type alert,
/// legacy record version TLS 1.2, length 2, level fatal. Valid before ServerHello in both
/// TLS 1.2 and TLS 1.3, so no TLS state is needed to send it.
pub(crate) const UNRECOGNIZED_NAME_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];

/// Upper bound on the alert write and TCP write shutdown, also capped by the intake deadline.
pub(crate) const UNRECOGNIZED_NAME_ALERT_LIMIT: std::time::Duration =
    std::time::Duration::from_secs(1);

/// Best-effort: write the alert and shut down the write half (FIN) before `deadline`. Shutdown
/// wins over an expired deadline, and both win over a ready writer, so a ready socket cannot
/// delay shutdown or outlive the deadline. Write errors and timeouts are ignored.
pub(crate) async fn send_unrecognized_name_alert<W, Shutdown>(
    writer: &mut W,
    deadline: tokio::time::Instant,
    shutdown: Shutdown,
) where
    W: AsyncWrite + Unpin,
    Shutdown: std::future::Future<Output = ()>,
{
    let mut written = 0;
    // Timers fire on millisecond ticks, so the write also checks the absolute deadline
    // before every poll: a stalled write that resumes late writes nothing more.
    let write = std::future::poll_fn(|cx| {
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Poll::Ready(());
            }
            let Some(remaining) = UNRECOGNIZED_NAME_ALERT
                .get(written..)
                .filter(|rest| !rest.is_empty())
            else {
                return Pin::new(&mut *writer).poll_shutdown(cx).map(|_| ());
            };
            match std::task::ready!(Pin::new(&mut *writer).poll_write(cx, remaining)) {
                Ok(0) | Err(_) => return Poll::Ready(()),
                Ok(count) => written += count,
            }
        }
    });
    tokio::select! {
        biased;
        () = shutdown => {}
        () = tokio::time::sleep_until(deadline) => {}
        () = write => {}
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alert_helper_writes_the_record_then_shuts_down() -> io::Result<()> {
        let (mut visitor, mut relay) = tokio::io::duplex(64);
        send_unrecognized_name_alert(
            &mut relay,
            tokio::time::Instant::now() + Duration::from_secs(1),
            std::future::pending(),
        )
        .await;
        let mut received = Vec::new();
        visitor.read_to_end(&mut received).await?;
        assert_eq!(received, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn alert_helper_prefers_ready_shutdown_over_a_ready_writer() -> io::Result<()> {
        let (mut visitor, mut relay) = tokio::io::duplex(64);
        send_unrecognized_name_alert(
            &mut relay,
            tokio::time::Instant::now() + Duration::from_secs(1),
            std::future::ready(()),
        )
        .await;
        drop(relay);
        let mut received = Vec::new();
        visitor.read_to_end(&mut received).await?;
        assert!(received.is_empty());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn alert_helper_skips_the_write_once_the_deadline_has_elapsed() -> io::Result<()> {
        for elapsed_by in [Duration::ZERO, Duration::from_millis(1)] {
            let (mut visitor, mut relay) = tokio::io::duplex(64);
            let deadline = tokio::time::Instant::now();
            tokio::time::advance(elapsed_by).await;
            send_unrecognized_name_alert(&mut relay, deadline, std::future::pending()).await;
            drop(relay);
            let mut received = Vec::new();
            visitor.read_to_end(&mut received).await?;
            assert!(received.is_empty(), "{elapsed_by:?}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn alert_helper_stops_a_stalled_write_at_the_deadline() -> io::Result<()> {
        // The 4-byte buffer stalls the 7-byte record while the Visitor reads nothing.
        let (mut visitor, mut relay) = tokio::io::duplex(4);
        let started = tokio::time::Instant::now();
        send_unrecognized_name_alert(
            &mut relay,
            started + Duration::from_secs(1),
            std::future::pending(),
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        drop(relay);
        let mut received = Vec::new();
        visitor.read_to_end(&mut received).await?;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT[..4]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn alert_helper_writes_nothing_more_once_a_stalled_write_passes_the_deadline()
    -> io::Result<()> {
        // A sub-millisecond deadline: the timer fires only on the next millisecond tick.
        let (mut visitor, mut relay) = tokio::io::duplex(4);
        let deadline = tokio::time::Instant::now() + Duration::from_micros(1_000_500);
        let alert = tokio::spawn(async move {
            send_unrecognized_name_alert(&mut relay, deadline, std::future::pending()).await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_micros(1_000_750)).await;
        // Drain the stalled bytes after the deadline, so the writer becomes ready again.
        let mut stalled = [0_u8; 4];
        visitor.read_exact(&mut stalled).await?;
        alert.await.map_err(io::Error::other)?;
        let mut rest = Vec::new();
        visitor.read_to_end(&mut rest).await?;
        assert!(rest.is_empty(), "wrote {rest:02x?} after the deadline");
        Ok(())
    }
}
