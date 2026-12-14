use super::client_sql::{
    ClientRow, CLIENT_COUNT_ACTIVE, CLIENT_COUNT_ALL, CLIENT_SELECT_ACTIVE, CLIENT_SELECT_ALL,
    CLIENT_SELECT_BY_ID, CLIENT_SELECT_BY_IP, CLIENT_SELECT_NEEDS_HOSTNAME_UPDATE,
    CLIENT_SELECT_NEEDS_MAC_UPDATE, UPDATE_HOSTNAME, UPDATE_HOSTNAME_FROM_PTR,
    UPDATE_HOSTNAME_UNLESS_MANUAL,
};
use super::{before_now, hours_before_now};
use crate::persistence::shared::clients::{
    ACTIVE_DAY, ACTIVE_WEEK, HOSTNAME_MAX_AGE, HOSTNAME_SEEN_WITHIN, MAC_MAX_AGE, MAC_SEEN_WITHIN,
    MDNS_NAME_HOLDS_FOR,
};
use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::row_to_client;
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::ClientRepository;
use ferrous_dns_domain::{
    config::DatabaseConfig, Client, ClientStats, DomainError, HostnameSource,
};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;
use std::net::IpAddr;
use tokio::sync::{mpsc, oneshot};
use tracing::{instrument, warn};

const UPDATE_MAC_SQL: &str = "UPDATE clients SET
                 mac_address = $1,
                 last_mac_update = $2,
                 updated_at = $3
             WHERE ip_address = $4";

enum ClientMsg {
    IpSeen(IpAddr),
    Flush(oneshot::Sender<()>),
}

pub struct PostgresClientRepository {
    pool: PgPool,
    sender: mpsc::Sender<ClientMsg>,
}

impl PostgresClientRepository {
    pub fn new(pool: PgPool, cfg: &DatabaseConfig) -> Self {
        let (sender, receiver) = mpsc::channel(cfg.client_channel_capacity);
        let write_pool = pool.clone();
        tokio::spawn(async move {
            Self::track_loop(write_pool, receiver).await;
        });
        Self { pool, sender }
    }

    async fn track_loop(pool: PgPool, mut receiver: mpsc::Receiver<ClientMsg>) {
        while let Some(msg) = receiver.recv().await {
            match msg {
                ClientMsg::IpSeen(ip) => {
                    let timestamp = Timestamp::now();

                    if let Err(e) = sqlx::query(
                        "INSERT INTO clients (ip_address, first_seen, last_seen, query_count)
                         VALUES ($1, $2, $3, 1)
                         ON CONFLICT(ip_address) DO UPDATE SET
                             last_seen = excluded.last_seen,
                             query_count = clients.query_count + 1,
                             updated_at = excluded.last_seen",
                    )
                    .bind(ip.to_string())
                    .bind(timestamp.to_sqlx())
                    .bind(timestamp.to_sqlx())
                    .execute(&pool)
                    .await
                    {
                        warn!(error = %e, %ip, "Failed to update client last_seen");
                    }
                }
                ClientMsg::Flush(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    }

    pub async fn flush_writes(&self) {
        let (tx, rx) = oneshot::channel();
        if self.sender.send(ClientMsg::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

#[async_trait]
impl ClientRepository for PostgresClientRepository {
    #[instrument(skip(self))]
    async fn get_or_create(&self, ip_address: IpAddr) -> Result<Client, DomainError> {
        let ip_str = ip_address.to_string();
        let now = Timestamp::now();

        sqlx::query(
            "INSERT INTO clients (ip_address, first_seen, last_seen, query_count)
             VALUES ($1, $2, $3, 0)
             ON CONFLICT(ip_address) DO NOTHING",
        )
        .bind(&ip_str)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(db_err("Failed to upsert client"))?;

        let row: ClientRow = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_BY_IP)
            .bind(&ip_str)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to fetch client after upsert"))?;

        row_to_client(row)
            .ok_or_else(|| DomainError::DatabaseError("Invalid client data".to_string()))
    }

    async fn update_last_seen(&self, ip_address: IpAddr) -> Result<(), DomainError> {
        let _ = self.sender.try_send(ClientMsg::IpSeen(ip_address));
        Ok(())
    }

    #[instrument(skip(self))]
    async fn update_mac_address(&self, ip_address: IpAddr, mac: String) -> Result<(), DomainError> {
        let now = Timestamp::now();

        sqlx::query(UPDATE_MAC_SQL)
            .bind(&mac)
            .bind(now.to_sqlx())
            .bind(now.to_sqlx())
            .bind(ip_address.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to update MAC address"))?;

        Ok(())
    }

    #[instrument(skip(self, updates))]
    async fn batch_update_mac_addresses(
        &self,
        updates: Vec<(IpAddr, String)>,
    ) -> Result<u64, DomainError> {
        if updates.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction"))?;

        let mut updated_count = 0u64;
        let now = Timestamp::now();

        for (ip_address, mac) in updates {
            let result = sqlx::query(UPDATE_MAC_SQL)
                .bind(&mac)
                .bind(now.to_sqlx())
                .bind(now.to_sqlx())
                .bind(ip_address.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_err("Failed to update MAC in batch"))?;

            updated_count += result.rows_affected();
        }

        tx.commit()
            .await
            .map_err(db_err("Failed to commit batch MAC update"))?;

        Ok(updated_count)
    }

    #[instrument(skip(self))]
    async fn update_hostname(
        &self,
        ip_address: IpAddr,
        hostname: String,
        source: HostnameSource,
    ) -> Result<(), DomainError> {
        let now = Timestamp::now();
        let query = match source {
            HostnameSource::Manual => UPDATE_HOSTNAME,
            HostnameSource::Mdns => UPDATE_HOSTNAME_UNLESS_MANUAL,
            HostnameSource::Ptr => UPDATE_HOSTNAME_FROM_PTR,
        };

        let mut update = sqlx::query(query)
            .bind(&hostname)
            .bind(source.as_str())
            .bind(now.to_sqlx())
            .bind(now.to_sqlx())
            .bind(ip_address.to_string());
        if source == HostnameSource::Ptr {
            update = update.bind(before_now(MDNS_NAME_HOLDS_FOR).to_sqlx());
        }
        update
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to update hostname"))?;

        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_all(&self, limit: u32, offset: u32) -> Result<Vec<Client>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_ALL)
            .bind(i64::from(limit))
            .bind(i64::from(offset))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to fetch clients"))?;

        Ok(rows.into_iter().filter_map(row_to_client).collect())
    }

    #[instrument(skip(self))]
    async fn get_page(
        &self,
        active_days: Option<u32>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Client>, u64), DomainError> {
        let cutoff =
            active_days.map(|days| before_now(SignedDuration::from_secs(i64::from(days) * 86_400)));
        let (select, count) = match cutoff {
            Some(cutoff) => (
                sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_ACTIVE).bind(cutoff.to_sqlx()),
                sqlx::query_as::<_, (i64,)>(CLIENT_COUNT_ACTIVE).bind(cutoff.to_sqlx()),
            ),
            None => (
                sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_ALL),
                sqlx::query_as::<_, (i64,)>(CLIENT_COUNT_ALL),
            ),
        };
        let rows = select
            .bind(i64::from(limit))
            .bind(i64::from(offset))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to fetch clients"))?;
        let (total,) = count
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count clients"))?;

        Ok((
            rows.into_iter().filter_map(row_to_client).collect(),
            total as u64,
        ))
    }

    #[instrument(skip(self))]
    async fn get_stats(&self) -> Result<ClientStats, DomainError> {
        let row = sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
            "SELECT
                COUNT(*) as total,
                COUNT(CASE WHEN last_seen > $1 THEN 1 END) as active_24h,
                COUNT(CASE WHEN last_seen > $2 THEN 1 END) as active_7d,
                COUNT(CASE WHEN mac_address IS NOT NULL THEN 1 END) as with_mac,
                COUNT(CASE WHEN hostname IS NOT NULL THEN 1 END) as with_hostname
             FROM clients",
        )
        .bind(before_now(ACTIVE_DAY).to_sqlx())
        .bind(before_now(ACTIVE_WEEK).to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err("Failed to fetch client stats"))?;

        Ok(ClientStats {
            total_clients: row.0 as u64,
            active_24h: row.1 as u64,
            active_7d: row.2 as u64,
            with_mac: row.3 as u64,
            with_hostname: row.4 as u64,
        })
    }

    #[instrument(skip(self))]
    async fn count_active_since(&self, hours: f32) -> Result<u64, DomainError> {
        let row = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM clients WHERE last_seen >= $1")
            .bind(hours_before_now(hours).to_sqlx())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count active clients"))?;

        Ok(row.0 as u64)
    }

    #[instrument(skip(self))]
    async fn delete_older_than(&self, days: u32) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM clients WHERE last_seen < $1")
            .bind(before_now(SignedDuration::from_secs(i64::from(days) * 86_400)).to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete old clients"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self))]
    async fn get_needs_mac_update(&self, limit: u32) -> Result<Vec<Client>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_NEEDS_MAC_UPDATE)
            .bind(before_now(MAC_MAX_AGE).to_sqlx())
            .bind(before_now(MAC_SEEN_WITHIN).to_sqlx())
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to fetch clients needing MAC update"))?;

        Ok(rows.into_iter().filter_map(row_to_client).collect())
    }

    #[instrument(skip(self))]
    async fn get_needs_hostname_update(&self, limit: u32) -> Result<Vec<Client>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_NEEDS_HOSTNAME_UPDATE)
            .bind(before_now(HOSTNAME_MAX_AGE).to_sqlx())
            .bind(before_now(MDNS_NAME_HOLDS_FOR).to_sqlx())
            .bind(before_now(HOSTNAME_SEEN_WITHIN).to_sqlx())
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to fetch clients needing hostname update"))?;

        Ok(rows.into_iter().filter_map(row_to_client).collect())
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<Client>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err("Failed to fetch client by id"))?;

        Ok(row.and_then(row_to_client))
    }

    #[instrument(skip(self))]
    async fn get_by_ip(&self, ip_address: IpAddr) -> Result<Option<Client>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_BY_IP)
            .bind(ip_address.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err("Failed to fetch client by ip"))?;

        Ok(row.and_then(row_to_client))
    }

    #[instrument(skip(self))]
    async fn assign_group(&self, client_id: i64, group_id: i64) -> Result<(), DomainError> {
        let result = sqlx::query(
            "UPDATE clients SET group_id = $1, updated_at = $2
             WHERE id = $3",
        )
        .bind(group_id)
        .bind(Timestamp::now().to_sqlx())
        .bind(client_id)
        .execute(&self.pool)
        .await
        .map_err(write_errors::group_member(
            "Failed to assign client to group",
            group_id,
        ))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!(
                "Client {client_id} not found"
            )));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn set_comment(&self, id: i64, comment: Option<String>) -> Result<(), DomainError> {
        let result = sqlx::query("UPDATE clients SET comment = $1, updated_at = $2 WHERE id = $3")
            .bind(&comment)
            .bind(Timestamp::now().to_sqlx())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to set client comment"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::ClientNotFound(format!(
                "Client {id} not found"
            )));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM clients WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete client"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("Client {id} not found")));
        }

        Ok(())
    }
}
