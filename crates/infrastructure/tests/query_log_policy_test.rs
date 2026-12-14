use ferrous_dns_domain::entities::query_log::{
    CookieFilter, DnssecStatusFilter, QueryCategory, QueryLogFilter,
};
use ferrous_dns_domain::{BlockSource, DnssecStatus, RecordType};
use ferrous_dns_infrastructure::persistence::shared::query_log::buckets::HOUR_SECS;
use ferrous_dns_infrastructure::persistence::shared::query_log::coverage::{
    first_open_hour, Coverage, HourSpan, CLOSE_LAG_SECS,
};
use ferrous_dns_infrastructure::persistence::shared::query_log::filter::{
    build_filters, SqlDialect, MALWARE_FILTER,
};
use ferrous_dns_infrastructure::persistence::shared::query_log::retention::retention_pause;
use ferrous_dns_infrastructure::persistence::shared::Bind;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::time::Duration;

const H: i64 = HOUR_SECS;

fn quoted_names(sql: &str) -> BTreeSet<&str> {
    sql.split('\'').skip(1).step_by(2).collect()
}

#[test]
fn test_sql_malware_lists_match_block_source_classification() {
    let expected: BTreeSet<&str> = BlockSource::ALL
        .into_iter()
        .filter(|s| s.is_malware())
        .map(|s| s.to_str())
        .collect();
    assert_eq!(quoted_names(MALWARE_FILTER), expected);

    let backfill =
        include_str!("../../../migrations/sqlite/20260923000002_backfill_query_log_rollups.sql");
    let list_start = backfill
        .find("block_source IN (")
        .expect("backfill classifies malware");
    let list = &backfill[list_start..];
    let list = &list[..list.find(')').expect("closed list")];
    assert_eq!(quoted_names(list), expected);
}

#[test]
fn test_retention_leaves_the_write_lock_free_for_at_least_as_long_as_a_batch_held_it() {
    assert_eq!(
        retention_pause(Duration::from_secs(3)),
        Duration::from_secs(3)
    );
    assert_eq!(
        retention_pause(Duration::from_millis(1)),
        Duration::from_millis(50)
    );
}

#[test]
fn test_first_open_hour_waits_the_close_lag() {
    assert_eq!(first_open_hour(10 * H + CLOSE_LAG_SECS - 1), 9 * H);
    assert_eq!(first_open_hour(10 * H + CLOSE_LAG_SECS), 10 * H);
}

#[test]
fn test_split_without_held_hour_is_all_raw() {
    let empty = Coverage {
        since: 0,
        until: 0,
        floor: 0,
    };
    let cutoff = 5 * H + 17;
    assert_eq!(
        empty.split(cutoff, 20 * H),
        HourSpan {
            from: cutoff,
            until: cutoff,
        }
    );
}

#[test]
fn test_split_uses_held_hours_inside_window() {
    let held = Coverage {
        since: 2 * H,
        until: 12 * H,
        floor: 0,
    };
    assert_eq!(
        held.split(5 * H + 17, 20 * H),
        HourSpan {
            from: 6 * H,
            until: 12 * H,
        }
    );
}

#[test]
fn test_split_clamps_hours_held_beyond_clock() {
    let ahead = Coverage {
        since: 2 * H,
        until: 12 * H,
        floor: 0,
    };
    assert_eq!(
        ahead.split(5 * H, 9 * H),
        HourSpan {
            from: 5 * H,
            until: 9 * H,
        }
    );
    assert!(ahead.holds_open_hours(9 * H));
    assert_eq!(
        ahead.without_hours_from(9 * H),
        Coverage {
            since: 2 * H,
            until: 9 * H,
            floor: 0,
        }
    );
}

#[test]
fn test_an_empty_range_holds_no_open_hours() {
    // The migration leaves `hour_since = hour_until`: nothing held, the job starts
    // from the current hour in both directions. Within the close lag of that hour,
    // `first_open` sits below it, and an empty range must not read as holding open
    // hours it would then have to give back.
    let fresh = Coverage {
        since: 10 * H,
        until: 10 * H,
        floor: 0,
    };
    assert!(!fresh.holds_open_hours(9 * H));
    assert_eq!(fresh.next_hour_ahead(10 * H), None);
    assert_eq!(fresh.previous_hour(Some(9 * H + 10)), Some(9 * H));
}

#[test]
fn test_next_hour_ahead_only_when_closed() {
    let held = Coverage {
        since: 2 * H,
        until: 5 * H,
        floor: 0,
    };
    assert_eq!(held.next_hour_ahead(6 * H), Some(5 * H));
    assert_eq!(held.next_hour_ahead(5 * H), None);
}

#[test]
fn test_previous_hour_respects_oldest_row_and_floor() {
    let held = Coverage {
        since: 5 * H,
        until: 8 * H,
        floor: 3 * H,
    };
    assert_eq!(held.previous_hour(Some(2 * H + 10)), Some(4 * H));
    assert_eq!(held.previous_hour(Some(4 * H + 10)), Some(4 * H));
    assert_eq!(held.previous_hour(Some(5 * H)), None);
    assert_eq!(held.previous_hour(None), None);

    let at_floor = Coverage {
        floor: 5 * H,
        ..held
    };
    assert_eq!(at_floor.previous_hour(Some(H)), None);
}

#[test]
fn test_with_hour_extends_the_side_it_was_picked_from() {
    let held = Coverage {
        since: 5 * H,
        until: 8 * H,
        floor: 0,
    };
    assert_eq!(held.with_hour(8 * H).until, 9 * H);
    assert_eq!(held.with_hour(4 * H).since, 4 * H);
}

#[test]
fn test_filter_builder_is_empty_without_filters() {
    let filter = QueryLogFilter::default();
    let sql = build_filters(&filter, SqlDialect::Sqlite);
    assert_eq!(sql.clauses, "");
    assert!(sql.binds.is_empty());
}

#[test]
fn test_filter_builder_keeps_fragment_and_bind_order() {
    let filter = QueryLogFilter {
        domain: Some("ads".to_string()),
        category: Some(QueryCategory::Blocked),
        client: Some("10_".to_string()),
        record_type: Some(RecordType::AAAA),
        dnssec_status: Some(DnssecStatusFilter::Is(DnssecStatus::Secure)),
        cookie: Some(CookieFilter::Without),
        excluded_record_types: vec![RecordType::PTR],
        min_response_time_us: Some(1500),
        ..QueryLogFilter::default()
    };
    let sql = build_filters(&filter, SqlDialect::Sqlite);
    assert_eq!(
        sql.clauses,
        concat!(
            " AND q.domain LIKE ? ESCAPE '\\'",
            " AND q.blocked = 1",
            " AND (q.client_ip LIKE ? ESCAPE '\\' OR c.hostname LIKE ? ESCAPE '\\' OR q.doh_client_id LIKE ? ESCAPE '\\' OR d.name LIKE ? ESCAPE '\\')",
            " AND q.record_type = ?",
            " AND q.dnssec_status = ?",
            " AND q.cookie IS NULL",
            " AND q.record_type NOT IN (?)",
            " AND q.response_time_ms >= ?",
        )
    );
    let text = |s: &str| Bind::Text(Cow::Owned(s.to_string()));
    assert_eq!(
        sql.binds,
        vec![
            text("%ads%"),
            text("%10\\_%"),
            text("%10\\_%"),
            text("%10\\_%"),
            text("%10\\_%"),
            text("AAAA"),
            text("Secure"),
            text("PTR"),
            Bind::Int(1500),
        ]
    );
}
