use ferrous_dns_infrastructure::persistence::sqlite::close_pools;
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

#[tokio::test]
async fn test_close_pools_closes_a_connection_returned_while_closing() {
    let returning = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let (hook_returning, hook_resume) = (returning.clone(), resume.clone());
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        // Parks the returning connection after sqlx checks whether the pool is
        // closed and before it goes back into the idle queue: a job that finishes
        // as SIGTERM arrives.
        .after_release(move |_, _| {
            let (returning, resume) = (hook_returning.clone(), hook_resume.clone());
            Box::pin(async move {
                returning.notify_one();
                resume.notified().await;
                Ok(true)
            })
        })
        .connect("sqlite::memory:")
        .await
        .unwrap();

    drop(pool.acquire().await.unwrap());
    tokio::time::timeout(Duration::from_secs(5), returning.notified())
        .await
        .expect("the dropped connection never reached after_release");

    let closing = close_pools(std::slice::from_ref(&pool));
    tokio::pin!(closing);
    assert!(futures::poll!(&mut closing).is_pending());
    resume.notify_one();
    closing.await;

    assert_eq!(
        pool.size(),
        0,
        "a connection returned while closing is still open, so SQLite keeps the WAL"
    );
}
