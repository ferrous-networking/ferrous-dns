//! Query Log entries for the tests that log through the stores.

use ferrous_dns_domain::{QueryLog, QuerySource, RecordType};

/// An answered client `A` query for `domain`, from 10.0.0.1, with nothing optional set.
pub fn client_query(domain: &str) -> QueryLog {
    QueryLog {
        id: None,
        domain: domain.into(),
        record_type: RecordType::A,
        client_ip: "10.0.0.1".parse().unwrap(),
        client_hostname: None,
        blocked: false,
        response_time_us: Some(100),
        cache_hit: false,
        cache_refresh: false,
        dnssec_status: None,
        dns64_synthesized: false,
        answers: None,
        upstream_server: None,
        upstream_pool: None,
        response_status: Some("NOERROR"),
        timestamp: None,
        query_source: QuerySource::Client,
        protocol: None,
        group_id: None,
        block_source: None,
        coalesced: None,
        cookie: None,
        doh_client_id: None,
    }
}
