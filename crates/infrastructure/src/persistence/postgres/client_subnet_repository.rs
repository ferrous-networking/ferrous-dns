use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_client_subnet, CLIENT_SUBNET_COLUMNS};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::ClientSubnetRepository;
use ferrous_dns_domain::{ClientSubnet, DomainError};
use ipnetwork::IpNetwork;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type SubnetRow = mappers::ClientSubnetRow<jiff_sqlx::Timestamp>;

pub struct PostgresClientSubnetRepository {
    pool: PgPool,
}

impl PostgresClientSubnetRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ClientSubnetRepository for PostgresClientSubnetRepository {
    #[instrument(skip(self))]
    async fn create(
        &self,
        network: IpNetwork,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<ClientSubnet, DomainError> {
        let now = Timestamp::now();
        let subnet_cidr = network.to_string();

        let row = sqlx::query_as::<_, SubnetRow>(AssertSqlSafe(format!(
            "INSERT INTO client_subnets (subnet_cidr, group_id, comment, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING {CLIENT_SUBNET_COLUMNS}"
        )))
        .bind(&subnet_cidr)
        .bind(group_id)
        .bind(&comment)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::client_subnet(
            "Failed to create client subnet",
            Some(&subnet_cidr),
            Some(group_id),
        ))?;

        Ok(row_to_client_subnet(row))
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<ClientSubnet>, DomainError> {
        let row = sqlx::query_as::<_, SubnetRow>(AssertSqlSafe(format!(
            "SELECT {CLIENT_SUBNET_COLUMNS}
             FROM client_subnets WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query subnet by id"))?;

        Ok(row.map(row_to_client_subnet))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<ClientSubnet>, DomainError> {
        let rows = sqlx::query_as::<_, SubnetRow>(AssertSqlSafe(format!(
            "SELECT {CLIENT_SUBNET_COLUMNS}
             FROM client_subnets
             ORDER BY date_trunc('second', created_at) DESC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all subnets"))?;

        Ok(rows.into_iter().map(row_to_client_subnet).collect())
    }

    #[instrument(skip(self))]
    async fn update(
        &self,
        id: i64,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<ClientSubnet, DomainError> {
        let row = sqlx::query_as::<_, SubnetRow>(AssertSqlSafe(format!(
            "UPDATE client_subnets SET group_id = $1, comment = $2, updated_at = $3
             WHERE id = $4
             RETURNING {CLIENT_SUBNET_COLUMNS}"
        )))
        .bind(group_id)
        .bind(&comment)
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::client_subnet(
            "Failed to update client subnet",
            None,
            Some(group_id),
        ))?;

        row.map(row_to_client_subnet)
            .ok_or_else(|| DomainError::SubnetNotFound(format!("Subnet {id} not found")))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM client_subnets WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete subnet"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::SubnetNotFound(format!(
                "Subnet {id} not found"
            )));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn exists(&self, network: IpNetwork) -> Result<bool, DomainError> {
        let count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM client_subnets WHERE subnet_cidr = $1")
                .bind(network.to_string())
                .fetch_one(&self.pool)
                .await
                .map_err(db_err("Failed to check subnet existence"))?;

        Ok(count.0 > 0)
    }
}
