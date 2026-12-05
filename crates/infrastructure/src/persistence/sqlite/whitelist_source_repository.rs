use super::list_source_sql::SourceStore;
use crate::persistence::shared::list_sources::WHITELIST;
use async_trait::async_trait;
use ferrous_dns_application::ports::WhitelistSourceRepository;
use ferrous_dns_domain::{DomainError, WhitelistSource};
use sqlx::SqlitePool;

pub struct SqliteWhitelistSourceRepository {
    store: SourceStore,
}

impl SqliteWhitelistSourceRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            store: SourceStore::new(pool, &WHITELIST),
        }
    }
}

#[async_trait]
impl WhitelistSourceRepository for SqliteWhitelistSourceRepository {
    async fn create(
        &self,
        name: String,
        url: Option<String>,
        group_ids: Vec<i64>,
        comment: Option<String>,
        enabled: bool,
    ) -> Result<WhitelistSource, DomainError> {
        self.store
            .create(name, url, group_ids, comment, enabled)
            .await
            .map(Into::into)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<WhitelistSource>, DomainError> {
        Ok(self.store.get_by_id(id).await?.map(Into::into))
    }

    async fn get_all(&self) -> Result<Vec<WhitelistSource>, DomainError> {
        Ok(self
            .store
            .get_all()
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        url: Option<Option<String>>,
        group_ids: Option<Vec<i64>>,
        comment: Option<String>,
        enabled: Option<bool>,
    ) -> Result<WhitelistSource, DomainError> {
        self.store
            .update(id, name, url, group_ids, comment, enabled)
            .await
            .map(Into::into)
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        self.store.delete(id).await
    }
}
