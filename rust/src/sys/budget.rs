/// Windows rename contention policy. Unix publishes in a single attempt.
#[derive(Clone, Copy, Debug)]
pub enum WriteBudget {
    /// Best-effort publication with the original stall and retry limits.
    Legacy,
    /// Interactive installation with a longer, finite allowance.
    Patient,
    /// Share the caller's absolute deadline, reserving time for cleanup.
    /// Bounds scheduled waits, not synchronous I/O or scheduler latency.
    Until(std::time::Instant),
}
