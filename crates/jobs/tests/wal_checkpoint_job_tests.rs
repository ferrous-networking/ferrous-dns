use async_trait::async_trait;
use ferrous_dns_application::ports::{WalCheckpointOutcome, WalCheckpointer};
use ferrous_dns_domain::DomainError;
use ferrous_dns_jobs::WalCheckpointJob;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct CountingCheckpointer {
    calls: AtomicUsize,
}

#[async_trait]
impl WalCheckpointer for CountingCheckpointer {
    async fn checkpoint(&self) -> Result<WalCheckpointOutcome, DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(WalCheckpointOutcome::Partial {
            log_frames: 10,
            checkpointed_frames: 4,
        })
    }
}

#[tokio::test]
async fn test_checkpoint_once_reports_the_checkpointer_outcome() {
    let checkpointer = Arc::new(CountingCheckpointer {
        calls: AtomicUsize::new(0),
    });
    let job = WalCheckpointJob::new(checkpointer.clone(), 1);

    let outcome = job.checkpoint_once().await.unwrap();

    assert_eq!(
        outcome,
        WalCheckpointOutcome::Partial {
            log_frames: 10,
            checkpointed_frames: 4,
        }
    );
    assert_eq!(checkpointer.calls.load(Ordering::SeqCst), 1);
}
