//! Shared Endpoint Visitor-capacity configuration policy.
/// Default `max-visitor-streams` before Unix fd sizing.
pub(crate) const DEFAULT_VISITOR_CAPACITY: usize = 16_384;
pub(crate) const MIN_VISITOR_CAPACITY: usize = crate::tunnel::MAX_IDLE_VISITOR_CREDIT;
pub(crate) const MAX_VISITOR_CAPACITY: usize = 1_048_576;
