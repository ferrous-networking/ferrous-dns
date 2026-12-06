//! Tests for the `POST /cache/flush` admin endpoint.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferrous_dns_domain::RecordType;
use ferrous_dns_infrastructure::dns::cache::coarse_clock;
use ferrous_dns_infrastructure::dns::{
    BorrowedKey, CachedAddresses, CachedData, DnsCache, DnsCacheAccess,
};
use helpers::{get_json, TestApp};
use http_body_util::BodyExt;
use serde_json::Value;
use std::net::IpAddr;
use std::sync::Arc;
use tower::ServiceExt;

mod helpers;

async fn test_app() -> TestApp {
    TestApp::builder().cache_max_entries(1000).build().await
}

fn make_ip_data(ip: &str) -> CachedData {
    let addr: IpAddr = ip.parse().unwrap();
    CachedData::IpAddresses(CachedAddresses::new(Arc::new(vec![addr])))
}

/// Two shared answers, one split-horizon answer for group 3, one negative
/// answer and one local DNS record.
fn seed(cache: &DnsCache) {
    coarse_clock::tick();
    cache.insert(
        "a.test",
        RecordType::A,
        make_ip_data("192.0.2.1"),
        300,
        None,
    );
    cache.insert(
        "b.test",
        RecordType::A,
        make_ip_data("192.0.2.2"),
        300,
        None,
    );
    DnsCacheAccess::insert(
        cache,
        BorrowedKey::new("corp.test", RecordType::A).in_view(3),
        make_ip_data("10.1.1.1"),
        300,
        None,
        false,
    );
    cache.insert(
        "nx.test",
        RecordType::A,
        CachedData::NegativeResponse,
        300,
        None,
    );
    cache.insert_permanent("nas.home.lan", RecordType::A, make_ip_data("10.0.0.5"), 300);
}

async fn flush(app: Router) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/cache/flush")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn test_flush_cache_returns_the_counts_and_keeps_local_records() {
    let TestApp {
        router: app, cache, ..
    } = test_app().await;
    seed(&cache);

    let (status, json) = flush(app.clone()).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["removed"], 4, "three answers and one negative answer");
    assert_eq!(json["local_records_kept"], 1);

    let entries = get_json(app, "/cache/entries").await;
    assert_eq!(entries["total"], 1);
    assert_eq!(entries["data"][0]["domain"], "nas.home.lan");
    assert_eq!(entries["data"][0]["permanent"], true);
}

#[tokio::test]
async fn test_flush_cache_on_an_empty_cache_reports_zero() {
    let TestApp { router: app, .. } = test_app().await;

    let (status, json) = flush(app).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["removed"], 0);
    assert_eq!(json["local_records_kept"], 0);
}

#[tokio::test]
async fn test_flush_cache_leaves_the_metrics_counters() {
    let TestApp {
        router: app, cache, ..
    } = test_app().await;
    seed(&cache);
    assert!(cache.get("a.test", &RecordType::A).is_some());
    assert!(cache.get("absent.test", &RecordType::A).is_none());
    assert!(cache.remove("b.test", &RecordType::A));
    let before = get_json(app.clone(), "/cache/metrics").await;

    let (status, _) = flush(app.clone()).await;
    assert_eq!(status, StatusCode::OK);

    let after = get_json(app, "/cache/metrics").await;
    for counter in ["hits", "misses", "evictions"] {
        assert_eq!(after[counter], before[counter], "{counter}");
    }
}

#[tokio::test]
async fn test_flush_cache_needs_auth() {
    let TestApp {
        mut state, cache, ..
    } = test_app().await;
    seed(&cache);
    let mut config = ferrous_dns_domain::Config::default();
    config.auth.enabled = true;
    state.auth.get_auth_status = Arc::new(
        ferrous_dns_application::use_cases::GetAuthStatusUseCase::new(Arc::new(
            tokio::sync::RwLock::new(config),
        )),
    );
    let app = ferrous_dns_api::create_api_router_with_openapi(state).0;

    let (status, _) = flush(app).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        cache.get("a.test", &RecordType::A).is_some(),
        "a refused flush must remove nothing"
    );
}
