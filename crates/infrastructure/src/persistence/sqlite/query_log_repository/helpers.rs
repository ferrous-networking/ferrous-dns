use crate::persistence::shared::query_log::stats::{parse_answers, to_static_response_status};
use ferrous_dns_domain::{
    BlockSource, ClientProtocol, DnssecStatus, QueryLog, QuerySource, RecordType,
};
use sqlx::sqlite::SqliteRow;
use sqlx::Row;
use std::sync::Arc;

pub fn row_to_query_log(row: SqliteRow) -> Option<QueryLog> {
    let client_ip_str: String = row.get("client_ip");
    let record_type_str: String = row.get("record_type");
    let domain_str: String = row.get("domain");

    let dnssec_status: Option<DnssecStatus> = row
        .get::<Option<String>, _>("dnssec_status")
        .and_then(|s| s.parse().ok());
    let response_status: Option<&'static str> = row
        .get::<Option<String>, _>("response_status")
        .and_then(|s| to_static_response_status(&s));

    let query_source = row
        .get::<Option<String>, _>("query_source")
        .and_then(|s| s.parse().ok())
        .unwrap_or(QuerySource::Client);
    let protocol: Option<ClientProtocol> = row
        .get::<Option<String>, _>("protocol")
        .and_then(|s| s.parse().ok());
    let block_source: Option<BlockSource> = row
        .get::<Option<String>, _>("block_source")
        .and_then(|s| s.parse().ok());
    let coalesced = row
        .get::<Option<String>, _>("coalesced")
        .and_then(|s| s.parse().ok());
    let cookie = row
        .get::<Option<String>, _>("cookie")
        .and_then(|s| s.parse().ok());
    let doh_client_id = row
        .get::<Option<String>, _>("doh_client_id")
        .map(|s| Arc::from(s.as_str()));

    Some(QueryLog {
        id: Some(row.get("id")),
        domain: Arc::from(domain_str.as_str()),
        record_type: record_type_str.parse::<RecordType>().ok()?,
        client_ip: client_ip_str.parse().ok()?,
        client_hostname: row
            .get::<Option<String>, _>("hostname")
            .map(|s| Arc::from(s.as_str())),
        blocked: row.get::<i64, _>("blocked") != 0,
        response_time_us: row
            .get::<Option<i64>, _>("response_time_ms")
            .map(|t| t as u64),
        cache_hit: row.get::<i64, _>("cache_hit") != 0,
        cache_refresh: row.get::<i64, _>("cache_refresh") != 0,
        dnssec_status,
        dns64_synthesized: row.get::<i64, _>("dns64_synthesized") != 0,
        answers: parse_answers(row.get("answers")),
        upstream_server: row
            .get::<Option<String>, _>("upstream_server")
            .map(|s| Arc::from(s.as_str())),
        upstream_pool: row
            .get::<Option<String>, _>("upstream_pool")
            .map(|s| Arc::from(s.as_str())),
        response_status,
        // `datetime()` yields NULL for an unparseable stored value.
        timestamp: row.get("created_at"),
        query_source,
        protocol,
        group_id: row.get("group_id"),
        block_source,
        coalesced,
        cookie,
        doh_client_id,
    })
}
