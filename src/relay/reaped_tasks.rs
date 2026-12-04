//! Relay accept-loop task storage that stays bounded while the Relay runs.

use std::future::Future;
use std::panic::AssertUnwindSafe;

use futures_util::FutureExt as _;
use tokio::task::JoinSet;

/// The Relay accept-loop work a [`ReapedTasks`] set holds, named in panic logs.
#[derive(Clone, Copy, Debug)]
pub(super) enum RelayTaskKind {
    VisitorIntake,
    TunnelHandshake,
}

impl RelayTaskKind {
    fn log_name(self) -> &'static str {
        match self {
            Self::VisitorIntake => "visitor-intake",
            Self::TunnelHandshake => "tunnel-handshake",
        }
    }
}

/// Spawned Visitor intake or Tunnel handshake tasks.
///
/// Every `spawn` first removes finished tasks, so right after a spawn storage holds only the
/// live tasks plus the new one, however busy the listeners are. Finished tasks linger only
/// until the next spawn, and admission budgets bound the peak. A task that panics is caught inside the task, logged under its own connection
/// context without the panic payload (the process panic hook reports the panic separately; the
/// `runewarp` binary's hook omits the payload too), and
/// ends like any other task, so a panic never crashes or wedges the Relay and its admission
/// permits are released by unwinding.
pub(super) struct ReapedTasks {
    tasks: JoinSet<()>,
    kind: RelayTaskKind,
}

impl ReapedTasks {
    pub(super) fn new(kind: RelayTaskKind) -> Self {
        Self {
            tasks: JoinSet::new(),
            kind,
        }
    }

    /// Spawn `task` in the caller's connection log context.
    pub(super) fn spawn<F>(&mut self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // Only `abort_and_join` cancels tasks, and panics are caught in the task.
        while self.tasks.try_join_next().is_some() {}
        let kind = self.kind;
        self.tasks
            .spawn(crate::relay_connection_log::inherit(async move {
                if AssertUnwindSafe(task).catch_unwind().await.is_err() {
                    crate::runtime_log::relay_task_panicked(kind.log_name());
                }
            }));
    }

    /// Abort every task and wait for each to stop, returning how many were cut short.
    pub(super) async fn abort_and_join(&mut self) -> usize {
        self.tasks.abort_all();
        let mut cancelled = 0;
        while let Some(result) = self.tasks.join_next().await {
            if result.is_err() {
                cancelled += 1;
            }
        }
        cancelled
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.tasks.len()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::writer::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::{ReapedTasks, RelayTaskKind};
    use crate::relay_connection_log::{CONNECTION_LOG, ConnectionLogContext};
    use crate::tunnel::RelayRuntimeGeneration;

    #[tokio::test]
    async fn finished_tasks_are_reaped_on_each_spawn() {
        let mut tasks = ReapedTasks::new(RelayTaskKind::VisitorIntake);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for _ in 0..1_000 {
                let (done, finished) = tokio::sync::oneshot::channel();
                tasks.spawn(async move {
                    let _ = done.send(());
                });
                let _ = finished.await;
                tokio::task::yield_now().await;
                assert!(tasks.len() <= 2, "stored tasks: {}", tasks.len());
            }
        })
        .await
        .expect("sequential tasks should finish");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn panicked_tasks_are_reaped_and_logged_without_their_payload() {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false),
        );
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut tasks = ReapedTasks::new(RelayTaskKind::TunnelHandshake);
        let context = ConnectionLogContext::allocate(RelayRuntimeGeneration::generate())
            .expect("connection context");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (started, panicking) = tokio::sync::oneshot::channel::<()>();
            CONNECTION_LOG.sync_scope(context, || {
                tasks.spawn(async move {
                    let _ = started.send(());
                    panic!("peer-provided 192.0.2.1");
                });
            });
            let _ = panicking.await;
            tokio::task::yield_now().await;
            tasks.spawn(async {});
        })
        .await
        .expect("tasks should finish");

        assert!(tasks.len() <= 1, "stored tasks: {}", tasks.len());
        let output = buffer.read();
        assert!(
            output.contains(&format!(
                "ERROR relay task panicked: task=tunnel-handshake relay-generation={} connection-id={}",
                context.generation, context.connection_id
            )),
            "{output}"
        );
        assert!(!output.contains("192.0.2.1"), "{output}");
    }

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn read(&self) -> String {
            String::from_utf8(
                self.0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )
            .unwrap_or_default()
        }
    }

    struct BufferWriter(SharedBuffer);

    impl Write for BufferWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }
}
