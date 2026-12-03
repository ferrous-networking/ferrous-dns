use axum::body::Body;
use axum::http::{Request, StatusCode};
use ferrous_dns_api::create_api_router_with_openapi;
use ferrous_dns_application::ports::QueryLogRepository;
use ferrous_dns_domain::{ClientProtocol, QueryLog, QuerySource, RecordType};
use helpers::{get_json, TestApp};
use serde_json::Value;
use std::time::Duration;
use tower::ServiceExt;

mod helpers;

async fn seeded() -> TestApp {
    let app = TestApp::new().await;
    for (domain, response_time_us) in [
        ("zero.example", Some(0_u64)),
        ("fast.example", Some(10_u64)),
        ("medium.example", Some(50_u64)),
        ("just-over.example", Some(51_u64)),
        ("slow.example", Some(100_u64)),
        ("unknown.example", None),
    ] {
        app.query_log
            .log_query(&QueryLog {
                id: None,
                domain: domain.into(),
                record_type: RecordType::A,
                client_ip: "192.0.2.1".parse().unwrap(),
                client_hostname: None,
                blocked: false,
                response_time_us,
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
                protocol: Some(ClientProtocol::Udp),
                group_id: None,
                block_source: None,
                coalesced: None,
                cookie: None,
                doh_client_id: None,
            })
            .await
            .unwrap();
    }
    for _ in 0..40 {
        if sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM query_log")
            .fetch_one(&app.pool)
            .await
            .unwrap()
            == 6
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    app
}

fn domains(json: &Value) -> Vec<&str> {
    json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["domain"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn queries_filter_and_sort_by_response_time_with_offset_paging() {
    let app = seeded().await;

    let filtered = get_json(
        app.router.clone(),
        "/queries?domain=example&category=allowed&min_response_ms=0.05&sort=response_time&order=asc&limit=1&offset=2",
    )
    .await;
    assert_eq!(filtered["total"], 3);
    assert_eq!(filtered["records_total"], 6);
    assert_eq!(filtered["offset"], 2);
    assert_eq!(domains(&filtered), ["slow.example"]);
    assert_eq!(filtered["next_cursor"], Value::Null);

    // Exact trailing-zero decimal keeps the exact 50 us boundary.
    let exact_fifty = get_json(
        app.router.clone(),
        "/queries?min_response_ms=0.0500&sort=response_time&order=asc&limit=10",
    )
    .await;
    assert_eq!(
        domains(&exact_fifty),
        ["medium.example", "just-over.example", "slow.example"]
    );

    // Fractional microsecond ceiling: 0.0504 ms = 50.4 us -> >= 51 us (excludes 50 us).
    let ceil_fifty_point_four = get_json(
        app.router.clone(),
        "/queries?min_response_ms=0.0504&sort=response_time&order=asc&limit=10",
    )
    .await;
    assert_eq!(
        domains(&ceil_fifty_point_four),
        ["just-over.example", "slow.example"]
    );

    let descending = get_json(
        app.router.clone(),
        "/queries?sort=response_time&order=desc&limit=6&offset=0",
    )
    .await;
    assert_eq!(
        domains(&descending),
        [
            "slow.example",
            "just-over.example",
            "medium.example",
            "fast.example",
            "zero.example",
            "unknown.example"
        ]
    );
    assert_eq!(descending["next_cursor"], Value::Null);

    let ascending = get_json(
        app.router.clone(),
        "/queries?sort=RESPONSE_TIME&order=ASC&limit=6&offset=0",
    )
    .await;
    assert_eq!(
        domains(&ascending),
        [
            "zero.example",
            "fast.example",
            "medium.example",
            "just-over.example",
            "slow.example",
            "unknown.example"
        ]
    );
    assert_eq!(ascending["next_cursor"], Value::Null);

    // min_response_ms=0 excludes rows with NULL response time.
    let non_null = get_json(app.router.clone(), "/queries?min_response_ms=0&limit=10").await;
    assert_eq!(non_null["total"], 5);
    assert!(!domains(&non_null).contains(&"unknown.example"));

    // Positive sub-microsecond thresholds (even below f64::MIN_POSITIVE) ceiling to 1 us.
    for tiny in ["0.0001", "1e-324"] {
        let positive_tiny = get_json(
            app.router.clone(),
            &format!("/queries?min_response_ms={tiny}&limit=10"),
        )
        .await;
        assert_eq!(positive_tiny["total"], 4, "{tiny}");
        assert!(!domains(&positive_tiny).contains(&"zero.example"), "{tiny}");
    }

    // Exact i64::MAX microsecond boundary is accepted (returns 0 rows, not 400).
    let max_ok = get_json(
        app.router.clone(),
        "/queries?min_response_ms=9223372036854775.807&limit=10",
    )
    .await;
    assert_eq!(max_ok["total"], 0);

    // Empty query parameters fall back to defaults like other optional filters.
    let empty_params = get_json(
        app.router.clone(),
        "/queries?sort=&order=&min_response_ms=&limit=10",
    )
    .await;
    assert_eq!(empty_params["total"], 6);

    // Default time sort keeps cursor paging when combined with min_response_ms.
    let first_cursor_page =
        get_json(app.router.clone(), "/queries?min_response_ms=0.05&limit=2").await;
    assert_eq!(first_cursor_page["total"], 3);
    let cursor = first_cursor_page["next_cursor"]
        .as_i64()
        .expect("time-sorted min_response_ms page should emit next_cursor");
    let second_cursor_page = get_json(
        app.router,
        &format!("/queries?min_response_ms=0.05&limit=2&cursor={cursor}"),
    )
    .await;
    assert_eq!(second_cursor_page["data"].as_array().unwrap().len(), 1);
    assert_eq!(second_cursor_page["next_cursor"], Value::Null);
}

#[tokio::test]
async fn queries_reject_invalid_response_time_parameters() {
    let app = TestApp::new().await;
    for uri in [
        "/queries?sort=latency",
        "/queries?order=sideways",
        "/queries?order=asc",
        "/queries?sort=time&order=asc",
        "/queries?min_response_ms=-1",
        "/queries?min_response_ms=-0.001",
        "/queries?min_response_ms=NaN",
        "/queries?min_response_ms=Infinity",
        "/queries?min_response_ms=1e309",
        "/queries?min_response_ms=9223372036854775.8071",
        "/queries?min_response_ms=9223372036854775.808",
        "/queries?min_response_ms=9223372036854776",
        "/queries?sort=response_time&cursor=1",
    ] {
        let response = app
            .router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}

#[tokio::test]
async fn openapi_spec_documents_min_response_ms_as_number_and_400_response() {
    let app = TestApp::new().await;
    let spec = serde_json::to_value(create_api_router_with_openapi(app.state).1).unwrap();
    let op = &spec["paths"]["/queries"]["get"];
    assert!(op["responses"].get("400").is_some(), "missing 400 response");
    let param = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "min_response_ms")
        .expect("min_response_ms param missing from OpenAPI spec");
    assert_eq!(
        param["schema"]["type"],
        serde_json::json!(["number", "null"]),
        "{param}"
    );
}
