use super::entry::QueryLogEntry;
use crate::dns::cache::coarse_clock::coarse_now_secs;
use ferrous_dns_application::drop_counter::DropCounter;
use ferrous_dns_domain::{config::DatabaseConfig, DomainError, QueryLog};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Stores one batch of the query log. Each adapter writes the rows and their minute
/// rollup in one transaction.
pub(crate) trait BatchWriter: Send + Sync + 'static {
    fn write(&self, batch: &[QueryLogEntry]) -> impl Future<Output = ()> + Send;
}

/// The DNS path's side of the query log: sampling, then a bounded channel that a
/// writer task drains in batches.
pub(crate) struct QueryLogIntake {
    sender: mpsc::Sender<QueryLogEntry>,
    sample_rate: u32,
    sample_counter: AtomicU64,
    dropped: Arc<DropCounter>,
}

impl QueryLogIntake {
    /// Starts the writer task. Entries dropped because the batching channel is full
    /// count in `dropped`.
    pub(crate) fn start<W: BatchWriter>(
        writer: W,
        cfg: &DatabaseConfig,
        dropped: Arc<DropCounter>,
    ) -> Self {
        let channel_capacity = cfg.query_log_channel_capacity;
        let max_batch_size = cfg.query_log_max_batch_size;
        let flush_interval_ms = cfg.query_log_flush_interval_ms;

        let (sender, receiver) = mpsc::channel(channel_capacity);

        tokio::spawn(async move {
            flush_loop(writer, receiver, max_batch_size, flush_interval_ms).await;
        });

        info!(
            channel_capacity,
            batch_size = max_batch_size,
            flush_interval_ms,
            sample_rate = cfg.query_log_sample_rate,
            "Query log batching enabled"
        );

        Self {
            sender,
            sample_rate: cfg.query_log_sample_rate,
            sample_counter: AtomicU64::new(0),
            dropped,
        }
    }

    pub(crate) fn log(&self, query: &QueryLog) -> Result<(), DomainError> {
        if self.sample_rate > 1 {
            let n = self.sample_counter.fetch_add(1, Ordering::Relaxed);
            if !n.is_multiple_of(self.sample_rate as u64) {
                return Ok(());
            }
        }

        let entry = QueryLogEntry::from_query_log(query);
        match self.sender.try_send(entry) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // At most one warning per second keeps overload from becoming log I/O.
                if let Some(report) = self.dropped.record(coarse_now_secs()) {
                    warn!(
                        dropped = report.since_last,
                        total_dropped = report.total,
                        "Query log channel full; entries dropped"
                    );
                }
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                error!("Query log channel closed");
                Ok(())
            }
        }
    }
}

async fn flush_loop<W: BatchWriter>(
    writer: W,
    mut receiver: mpsc::Receiver<QueryLogEntry>,
    max_batch_size: usize,
    flush_interval_ms: u64,
) {
    let mut batch: Vec<QueryLogEntry> = Vec::with_capacity(max_batch_size);
    let mut flush_interval = tokio::time::interval(Duration::from_millis(flush_interval_ms));

    loop {
        tokio::select! {
            maybe_entry = receiver.recv() => {
                match maybe_entry {
                    Some(entry) => {
                        batch.push(entry);
                        while batch.len() < max_batch_size {
                            match receiver.try_recv() {
                                Ok(e) => batch.push(e),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= max_batch_size {
                            flush(&writer, &mut batch).await;
                        }
                    }
                    None => {
                        flush(&writer, &mut batch).await;
                        info!("Query log flush task shutting down");
                        return;
                    }
                }
            }
            _ = flush_interval.tick() => {
                flush(&writer, &mut batch).await;
            }
        }
    }
}

async fn flush<W: BatchWriter>(writer: &W, batch: &mut Vec<QueryLogEntry>) {
    if batch.is_empty() {
        return;
    }
    writer.write(batch).await;
    batch.clear();
}
