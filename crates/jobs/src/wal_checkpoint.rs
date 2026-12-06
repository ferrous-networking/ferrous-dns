use ferrous_dns_application::ports::{WalCheckpointOutcome, WalCheckpointer};
use ferrous_dns_domain::DomainError;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, warn};

pub struct WalCheckpointJob {
    checkpointer: Arc<dyn WalCheckpointer>,
    interval_secs: u64,
}

impl WalCheckpointJob {
    pub fn new(checkpointer: Arc<dyn WalCheckpointer>, interval_secs: u64) -> Self {
        Self {
            checkpointer,
            interval_secs,
        }
    }

    pub async fn checkpoint_once(&self) -> Result<WalCheckpointOutcome, DomainError> {
        self.checkpointer.checkpoint().await
    }

    pub fn spawn(self) {
        info!(
            interval_secs = self.interval_secs,
            "Starting WAL checkpoint job (PASSIVE mode, TRUNCATE past 64 MiB)"
        );

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(self.interval_secs));
            loop {
                interval.tick().await;
                match self.checkpoint_once().await {
                    Ok(WalCheckpointOutcome::Complete { frames }) => {
                        info!(frames, "WAL passive checkpoint completed")
                    }
                    Ok(WalCheckpointOutcome::Truncated { frames }) => {
                        info!(frames, "WAL past 64 MiB checkpointed and truncated")
                    }
                    Ok(WalCheckpointOutcome::Partial {
                        log_frames,
                        checkpointed_frames,
                    }) => warn!(
                        log_frames,
                        checkpointed_frames, "WAL passive checkpoint partial: readers pin the WAL"
                    ),
                    Ok(WalCheckpointOutcome::Busy {
                        log_frames,
                        checkpointed_frames,
                    }) => warn!(
                        log_frames,
                        checkpointed_frames, "WAL passive checkpoint blocked by a busy lock"
                    ),
                    Ok(WalCheckpointOutcome::NotWal) => {
                        debug!("WAL checkpoint skipped: database is not in WAL mode")
                    }
                    Err(e) => error!(error = %e, "WAL checkpoint failed"),
                }
            }
        });
    }
}
