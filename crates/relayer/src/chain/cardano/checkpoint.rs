use std::time::Duration;

/// Reserve the maximum 2,443 observation transactions at eight seconds per inclusion, source
/// settlement lookahead and a retry allowance before the checkpoint expires.
/// Missing Mithril certification remains a separate availability requirement.
/// A shorter configured lifetime makes maintenance immediately due.
pub(crate) fn maintenance_budget() -> Duration {
    Duration::from_secs(2443 * 8 + 128 * 20 + 30 * 60 + 10)
}
