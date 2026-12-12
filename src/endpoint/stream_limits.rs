use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::metrics::EndpointMetrics;
use crate::runtime_log;
use crate::tunnel::AssociationLimits;

const SATURATION_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Bounds on the Visitor associations of one Endpoint instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VisitorQuicLimits {
    /// Associations, each with a backend UDP socket, across every Tunnel connection.
    pub(crate) max_associations: usize,
    /// How long an association lasts without a datagram in either direction.
    pub(crate) idle_timeout: Duration,
    pub(crate) contexts: AssociationLimits,
}

impl Default for VisitorQuicLimits {
    fn default() -> Self {
        Self {
            max_associations: 16_384,
            idle_timeout: Duration::from_secs(60),
            contexts: AssociationLimits::default(),
        }
    }
}

/// Endpoint routed-stream setup policy; the instance budget is operator-configurable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EndpointStreamLimits {
    pub(crate) max_stream_handlers: usize,
    pub(crate) client_hello_timeout: Duration,
    pub(crate) backend_connect_timeout: Duration,
    pub(crate) initial_backend_write_timeout: Duration,
    pub(crate) terminate_handshake_timeout: Duration,
    pub(crate) acme_challenge_handshake_timeout: Duration,
    pub(crate) visitor_quic: VisitorQuicLimits,
}

impl Default for EndpointStreamLimits {
    fn default() -> Self {
        Self {
            // Idle Visitor credits and active streams share this Endpoint-instance bound.
            max_stream_handlers: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            client_hello_timeout: Duration::from_secs(5),
            backend_connect_timeout: Duration::from_secs(5),
            initial_backend_write_timeout: Duration::from_secs(5),
            terminate_handshake_timeout: Duration::from_secs(5),
            acme_challenge_handshake_timeout: Duration::from_secs(5),
            visitor_quic: VisitorQuicLimits::default(),
        }
    }
}

impl EndpointStreamLimits {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            max_stream_handlers: 2,
            client_hello_timeout: Duration::from_millis(50),
            backend_connect_timeout: Duration::from_millis(50),
            initial_backend_write_timeout: Duration::from_millis(50),
            terminate_handshake_timeout: Duration::from_millis(50),
            acme_challenge_handshake_timeout: Duration::from_millis(50),
            visitor_quic: VisitorQuicLimits::default(),
        }
    }
}

/// Endpoint-instance aggregate bound shared by every live Tunnel connection.
#[derive(Clone)]
pub(crate) struct EndpointStreamBudget {
    limits: EndpointStreamLimits,
    metrics: EndpointMetrics,
    handlers: Arc<Semaphore>,
    associations: Arc<Semaphore>,
    oversized: Arc<AtomicU64>,
    last_saturation_log: Arc<Mutex<Option<Instant>>>,
    saturated: Arc<Mutex<bool>>,
}

impl EndpointStreamBudget {
    /// A budget with detached metrics, for library entry points without an Endpoint runtime.
    pub(crate) fn new(limits: EndpointStreamLimits) -> Self {
        Self::with_metrics(limits, EndpointMetrics::new(false))
    }

    pub(crate) fn with_metrics(limits: EndpointStreamLimits, metrics: EndpointMetrics) -> Self {
        Self {
            metrics,
            handlers: Arc::new(Semaphore::new(limits.max_stream_handlers)),
            associations: Arc::new(Semaphore::new(limits.visitor_quic.max_associations)),
            oversized: Arc::default(),
            last_saturation_log: Arc::new(Mutex::new(None)),
            saturated: Arc::new(Mutex::new(false)),
            limits,
        }
    }

    pub(crate) fn limits(&self) -> EndpointStreamLimits {
        self.limits
    }

    pub(crate) fn metrics(&self) -> &EndpointMetrics {
        &self.metrics
    }

    pub(crate) fn semaphore(&self) -> Arc<Semaphore> {
        self.handlers.clone()
    }

    /// One permit per live Visitor association.
    pub(crate) fn associations(&self) -> Arc<Semaphore> {
        self.associations.clone()
    }

    /// Counts a backend datagram over the Tunnel's datagram ceiling. It was dropped.
    pub(crate) fn note_oversized(&self) {
        self.oversized.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn oversized(&self) -> u64 {
        self.oversized.load(Ordering::Relaxed)
    }

    pub(crate) fn note_saturation(&self) {
        let now = Instant::now();
        let mut last_logged = self
            .last_saturation_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last_logged
            .as_ref()
            .is_some_and(|last| now.saturating_duration_since(*last) < SATURATION_LOG_INTERVAL)
        {
            return;
        }
        *last_logged = Some(now);
        *self
            .saturated
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        runtime_log::endpoint_stream_handler_saturated(
            self.metrics.active_stream_handlers(),
            self.limits.max_stream_handlers,
        );
    }

    pub(crate) fn note_recovery(&self) {
        let was_saturated = std::mem::replace(
            &mut *self
                .saturated
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            false,
        );
        if was_saturated {
            runtime_log::endpoint_stream_handler_recovered();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EndpointStreamBudget, EndpointStreamLimits};

    #[test]
    fn saturation_warning_reports_active_stream_handlers_not_the_limit() {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let budget = EndpointStreamBudget::new(EndpointStreamLimits::for_test());
        budget.metrics().credit_gauges().active.set(1);
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || budget.note_saturation());
        let output = String::from_utf8(buffer.0.lock().expect("buffer").clone()).expect("UTF-8");
        assert!(
            output.contains("endpoint stream handlers saturated: active-work=1 limit=2"),
            "{output}"
        );
    }

    #[test]
    fn recovery_is_armed_only_by_an_emitted_saturation_warning() {
        let budget = EndpointStreamBudget::new(EndpointStreamLimits::for_test());
        budget.note_saturation();
        assert!(*budget.saturated.lock().expect("saturation state"));
        budget.note_recovery();
        assert!(!*budget.saturated.lock().expect("saturation state"));

        // A suppressed warning during continued permit churn must not arm another recovery.
        budget.note_saturation();
        assert!(!*budget.saturated.lock().expect("saturation state"));
        budget.note_recovery();
        assert!(!*budget.saturated.lock().expect("saturation state"));
    }
}
