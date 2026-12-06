use async_trait::async_trait;
use ferrous_dns_application::ports::{WalCheckpointOutcome, WalCheckpointer};
use ferrous_dns_domain::DomainError;
use sqlx::{AssertSqlSafe, SqliteConnection, SqlitePool};

/// A WAL past this many frames (64 MiB at SQLite's default 4 KiB page) is truncated.
/// PASSIVE checkpoints copy frames back but leave them valid, and the first start after
/// a kill has to recover every valid frame before it can open the database.
const TRUNCATE_THRESHOLD_FRAMES: i64 = 16_384;

/// How long a truncation may wait for readers to leave the WAL. New writers are held off
/// while it waits, so this stays far below the write busy timeout.
const TRUNCATE_BUSY_TIMEOUT_MS: i64 = 2_000;

/// `map_err` adapter naming the step that failed; the checkpoint job logs the error.
fn checkpoint_err(step: &'static str) -> impl FnOnce(sqlx::Error) -> DomainError {
    move |e| DomainError::DatabaseError(format!("{step}: {e}"))
}

/// Parses a `(busy, log, checkpointed)` row.
fn outcome_from_row(
    (busy, log_frames, checkpointed_frames): (i64, i64, i64),
) -> WalCheckpointOutcome {
    if log_frames == -1 {
        WalCheckpointOutcome::NotWal
    } else if busy != 0 {
        WalCheckpointOutcome::Busy {
            log_frames,
            checkpointed_frames,
        }
    } else if checkpointed_frames < log_frames {
        WalCheckpointOutcome::Partial {
            log_frames,
            checkpointed_frames,
        }
    } else {
        WalCheckpointOutcome::Complete { frames: log_frames }
    }
}

fn log_frames(outcome: WalCheckpointOutcome) -> i64 {
    match outcome {
        WalCheckpointOutcome::Complete { frames } | WalCheckpointOutcome::Truncated { frames } => {
            frames
        }
        WalCheckpointOutcome::Partial { log_frames, .. }
        | WalCheckpointOutcome::Busy { log_frames, .. } => log_frames,
        WalCheckpointOutcome::NotWal => -1,
    }
}

/// Truncation waits for readers under a short busy timeout, then restores the
/// connection's own; if readers stay, SQLite falls back to a passive pass.
async fn truncate(
    conn: &mut SqliteConnection,
    log_frames: i64,
) -> Result<WalCheckpointOutcome, DomainError> {
    let (busy_timeout_ms,): (i64,) = sqlx::query_as("PRAGMA busy_timeout")
        .fetch_one(&mut *conn)
        .await
        .map_err(checkpoint_err("Failed to read the busy timeout"))?;
    sqlx::query(AssertSqlSafe(format!(
        "PRAGMA busy_timeout = {TRUNCATE_BUSY_TIMEOUT_MS}"
    )))
    .execute(&mut *conn)
    .await
    .map_err(checkpoint_err("Failed to shorten the busy timeout"))?;
    let row = sqlx::query_as::<_, (i64, i64, i64)>("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(&mut *conn)
        .await;
    sqlx::query(AssertSqlSafe(format!(
        "PRAGMA busy_timeout = {busy_timeout_ms}"
    )))
    .execute(&mut *conn)
    .await
    .map_err(checkpoint_err("Failed to restore the busy timeout"))?;

    Ok(
        match row.map_err(checkpoint_err("Failed to truncate the WAL"))? {
            (0, _, _) => WalCheckpointOutcome::Truncated { frames: log_frames },
            busy => outcome_from_row(busy),
        },
    )
}

/// A PASSIVE checkpoint, then a TRUNCATE one once the WAL is past 64 MiB.
pub struct SqliteWalCheckpointer {
    pool: SqlitePool,
}

impl SqliteWalCheckpointer {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl WalCheckpointer for SqliteWalCheckpointer {
    async fn checkpoint(&self) -> Result<WalCheckpointOutcome, DomainError> {
        let mut conn = self.pool.acquire().await.map_err(checkpoint_err(
            "Failed to get a connection for the checkpoint",
        ))?;
        let passive = sqlx::query_as::<_, (i64, i64, i64)>("PRAGMA wal_checkpoint(PASSIVE)")
            .fetch_one(&mut *conn)
            .await
            .map(outcome_from_row)
            .map_err(checkpoint_err("Failed to checkpoint the WAL"))?;

        let log_frames = log_frames(passive);
        if log_frames < TRUNCATE_THRESHOLD_FRAMES {
            return Ok(passive);
        }
        truncate(&mut conn, log_frames).await
    }
}
