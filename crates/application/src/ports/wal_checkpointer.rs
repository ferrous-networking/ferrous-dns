use async_trait::async_trait;
use ferrous_dns_domain::DomainError;

/// Result of one checkpoint pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalCheckpointOutcome {
    /// Every WAL frame was copied back into the database file.
    Complete { frames: i64 },
    /// The WAL had grown past the size limit; it was copied back and truncated to zero bytes.
    Truncated { frames: i64 },
    /// A reader's snapshot pinned the WAL, so only a prefix of the frames was copied back.
    Partial {
        log_frames: i64,
        checkpointed_frames: i64,
    },
    /// Another connection held a lock the checkpoint needed.
    Busy {
        log_frames: i64,
        checkpointed_frames: i64,
    },
    /// The database is not in WAL mode.
    NotWal,
}

/// Copies a write-ahead log back into its database, for a backend that keeps one
/// the server has to checkpoint itself.
#[async_trait]
pub trait WalCheckpointer: Send + Sync {
    async fn checkpoint(&self) -> Result<WalCheckpointOutcome, DomainError>;
}
