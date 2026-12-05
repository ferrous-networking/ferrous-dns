mod hour_rollup;
mod reader;
mod retention;
mod rollup;
mod timeline;
mod writer;

use crate::persistence::shared::query_log::hour_rollup::roll_up_hours;
use crate::persistence::shared::query_log::intake::QueryLogIntake;
use crate::persistence::shared::query_log::retention as shared_retention;
use crate::persistence::shared::query_log::stats::DomainVerdict;
use async_trait::async_trait;
use ferrous_dns_application::drop_counter::DropCounter;
use ferrous_dns_application::ports::{
    BlockedClientStatsRepository, ClientActivity, ClientActivityRepository, FreeSpaceReclaimer,
    PageAt, PagedQueryResult, QueryLogRepository, QueryLogRollupRepository, QueryLogStorage,
    QueryLogStorageRepository, TimeGranularity, TimelineBucket,
};
use ferrous_dns_domain::entities::query_log::{DnssecStats, QueryLogFilter};
use ferrous_dns_domain::{config::DatabaseConfig, DomainError, QueryLog, QueryStats};
use sqlx::SqlitePool;
use std::sync::Arc;
use std::time::Instant;
use writer::SqliteBatchWriter;

pub struct SqliteQueryLogRepository {
    write_pool: SqlitePool,
    read_pool: SqlitePool,
    intake: QueryLogIntake,
    /// Built once at startup, so this is when the server started serving.
    started_at: Instant,
}

impl SqliteQueryLogRepository {
    /// Entries dropped because the batching channel is full count in `dropped`.
    pub fn new(
        write_pool: SqlitePool,
        query_log_pool: SqlitePool,
        read_pool: SqlitePool,
        cfg: &DatabaseConfig,
        dropped: Arc<DropCounter>,
    ) -> Self {
        let writer = SqliteBatchWriter {
            pool: query_log_pool,
        };
        Self {
            write_pool,
            read_pool,
            intake: QueryLogIntake::start(writer, cfg, dropped),
            started_at: Instant::now(),
        }
    }
}

#[async_trait]
impl QueryLogRepository for SqliteQueryLogRepository {
    async fn log_query(&self, query: &QueryLog) -> Result<(), DomainError> {
        self.log_query_sync(query)
    }

    fn log_query_sync(&self, query: &QueryLog) -> Result<(), DomainError> {
        self.intake.log(query)
    }

    async fn get_recent(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<QueryLog>, DomainError> {
        reader::get_recent(&self.read_pool, limit, period_hours).await
    }

    async fn get_recent_paged(
        &self,
        limit: u32,
        page: PageAt,
        period_hours: f32,
        filter: &QueryLogFilter,
    ) -> Result<PagedQueryResult, DomainError> {
        reader::get_recent_paged(&self.read_pool, limit, page, period_hours, filter).await
    }

    async fn get_stats(&self, period_hours: f32) -> Result<QueryStats, DomainError> {
        reader::get_stats(&self.read_pool, period_hours, self.started_at).await
    }

    async fn get_dnssec_stats(&self, period_hours: f32) -> Result<DnssecStats, DomainError> {
        reader::get_dnssec_stats(&self.read_pool, period_hours).await
    }

    async fn get_timeline(
        &self,
        period_hours: f32,
        granularity: TimeGranularity,
    ) -> Result<Vec<TimelineBucket>, DomainError> {
        timeline::get_timeline(&self.read_pool, period_hours, granularity).await
    }

    async fn count_queries_since(&self, seconds_ago: i64) -> Result<u64, DomainError> {
        reader::count_queries_since(&self.read_pool, seconds_ago).await
    }

    async fn get_cache_stats(
        &self,
        period_hours: f32,
    ) -> Result<ferrous_dns_application::ports::CacheStats, DomainError> {
        reader::get_cache_stats(&self.read_pool, period_hours).await
    }

    async fn get_top_blocked_domains(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        reader::get_top_domains(&self.read_pool, DomainVerdict::Blocked, limit, period_hours).await
    }

    async fn get_top_allowed_domains(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        reader::get_top_domains(&self.read_pool, DomainVerdict::Allowed, limit, period_hours).await
    }

    async fn get_distinct_recent_domains(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        reader::get_top_domains(&self.read_pool, DomainVerdict::Any, limit, period_hours).await
    }

    async fn count_distinct_domains(&self, period_hours: f32) -> Result<u64, DomainError> {
        reader::count_distinct_domains(&self.read_pool, period_hours).await
    }

    async fn get_top_clients(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<(String, Option<String>, u64)>, DomainError> {
        reader::get_top_clients(&self.read_pool, limit, period_hours, false).await
    }

    async fn delete_older_than(&self, days: u32) -> Result<u64, DomainError> {
        shared_retention::delete_older_than(self, days).await
    }
}

#[async_trait]
impl BlockedClientStatsRepository for SqliteQueryLogRepository {
    async fn get_top_blocked_clients(
        &self,
        limit: u32,
        period_hours: f32,
    ) -> Result<Vec<(String, Option<String>, u64)>, DomainError> {
        reader::get_top_clients(&self.read_pool, limit, period_hours, true).await
    }
}

#[async_trait]
impl ClientActivityRepository for SqliteQueryLogRepository {
    async fn get_client_activity(
        &self,
        clients: &[String],
        bucket_secs: u32,
        period_hours: f32,
    ) -> Result<Vec<ClientActivity>, DomainError> {
        reader::get_client_activity(&self.read_pool, clients, bucket_secs, period_hours).await
    }
}

#[async_trait]
impl QueryLogStorageRepository for SqliteQueryLogRepository {
    async fn get_storage(&self, period_hours: f32) -> Result<QueryLogStorage, DomainError> {
        reader::get_storage(&self.read_pool, period_hours).await
    }
}

#[async_trait]
impl QueryLogRollupRepository for SqliteQueryLogRepository {
    async fn roll_up_hours(&self, max_hours: u32) -> Result<u32, DomainError> {
        roll_up_hours(self, max_hours)
            .await
            .map_err(crate::persistence::shared::db_err(
                "Failed to roll up query log hours",
            ))
    }
}

#[async_trait]
impl FreeSpaceReclaimer for SqliteQueryLogRepository {
    async fn reclaim_free_space(&self) -> Result<u64, DomainError> {
        reader::reclaim_free_pages(&self.write_pool)
            .await
            .map(|pages| pages as u64)
            .map_err(crate::persistence::shared::db_err(
                "Failed to give free pages back to the database file",
            ))
    }
}
