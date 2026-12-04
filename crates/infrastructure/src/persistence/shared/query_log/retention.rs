use std::time::Duration;

/// How long retention waits after a batch before taking the write lock again: at least
/// as long as the batch held it, so a large backlog on slow storage never keeps the
/// query-log writer, client tracking or sessions waiting out their busy timeout.
pub fn retention_pause(batch_elapsed: Duration) -> Duration {
    batch_elapsed.max(Duration::from_millis(50))
}
