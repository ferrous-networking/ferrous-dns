use axum::{
    Json, Router,
    extract::{ConnectInfo, OriginalUri, Path, Request},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use ferrous_dns_api::{AppState, create_api_router_with_openapi, metrics_routes};
use ferrous_dns_api_pihole::{PiholeAppState, create_pihole_router_with_openapi};
use socket2::{Protocol, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::info;
use utoipa::openapi::OpenApi;
use utoipa::openapi::server::Server;
use utoipa_scalar::{Scalar, Servable};

use super::doh::{DohContext, dns_query_handler, dns_query_with_id_handler};
use super::listener_socket::open_listener_socket;
use super::web_tls;

/// Where the Ferrous API answers, whether or not `pihole_compat` is on.
const FERROUS_API_BASE: &str = "/ferrous/api/v1";
/// Where the Pi-hole v6 API answers when `pihole_compat` is on.
const PIHOLE_API_BASE: &str = "/api";
/// The Ferrous API's base before v0.10.0 without Pi-hole compat. It redirects
/// to `FERROUS_API_BASE` until 2.0, while the Pi-hole API does not own it.
const LEGACY_API_BASE: &str = "/api";
/// The Ferrous API's base before v0.10.0 with Pi-hole compat. It redirects to
/// `FERROUS_API_BASE` until 2.0, in every mode.
const LEGACY_PIHOLE_MODE_API_BASE: &str = "/ferrous/api";

pub async fn start_doh_server(bind_addr: SocketAddr, doh: Arc<DohContext>) -> anyhow::Result<()> {
    info!(
        bind_address = %bind_addr,
        endpoint = format!("http://{}/dns-query", bind_addr),
        "Starting DoH server (DNS-over-HTTPS, RFC 8484)"
    );

    let listener = bind_web_listener(bind_addr)?;

    info!("DoH server ready on {}", bind_addr);

    serve_doh(listener, doh).await
}

/// Serves the dedicated plain-HTTP DoH endpoint on an already bound listener.
pub async fn serve_doh(listener: TcpListener, doh: Arc<DohContext>) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/dns-query", get(dns_query_handler).post(dns_query_handler))
        .route(
            "/dns-query/{client_id}",
            get(dns_query_with_id_handler).post(dns_query_with_id_handler),
        )
        .layer(axum::Extension(doh))
        .layer(middleware::map_request(canonical_peer));

    // The handler attributes each query to the socket peer.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

/// Binds a web or DoH listener on `bind`, in the address's family (see
/// `open_listener_socket`). Unlike the DNS listeners there is no
/// `SO_REUSEPORT`: a second server must fail to bind.
pub fn bind_web_listener(bind: SocketAddr) -> anyhow::Result<TcpListener> {
    let socket = open_listener_socket(bind, Type::STREAM, Protocol::TCP)?;
    socket.set_reuse_address(true)?;
    socket.bind(&bind.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// A dual-stack listener reports an IPv4 client as `::ffff:a.b.c.d`; every
/// handler gets the plain IPv4 address instead, as behind the DNS listeners.
async fn canonical_peer(mut request: Request) -> Request {
    if let Some(ConnectInfo(peer)) = request
        .extensions_mut()
        .get_mut::<ConnectInfo<SocketAddr>>()
    {
        peer.set_ip(peer.ip().to_canonical());
    }
    request
}

/// Headers on every web response: no framing by another site (both the CSP
/// form and the older one), no content-type guessing, and no dashboard URL in
/// the `Referer` sent to other sites. Not a full CSP: Alpine's standard build
/// evaluates expressions, which a script policy would have to allow.
fn with_security_headers(app: Router) -> Router {
    [
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("frame-ancestors 'self'"),
        ),
        (
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        ),
    ]
    .into_iter()
    .fold(app, |app, (name, value)| {
        app.layer(SetResponseHeaderLayer::if_not_present(name, value))
    })
}

pub async fn start_web_server(
    bind_addr: SocketAddr,
    ferrous_state: AppState,
    pihole_state: Option<PiholeAppState>,
    cors_allowed_origins: &[String],
    metrics_enabled: bool,
    doh: Option<Arc<DohContext>>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> anyhow::Result<()> {
    let scheme = if tls_config.is_some() {
        "https"
    } else {
        "http"
    };

    if pihole_state.is_some() {
        info!(
            bind_address = %bind_addr,
            dashboard_url = format!("{}://{}", scheme, bind_addr),
            ferrous_api_url = format!("{}://{}{}", scheme, bind_addr, FERROUS_API_BASE),
            pihole_api_url = format!("{}://{}{}", scheme, bind_addr, PIHOLE_API_BASE),
            "Starting web server (Pi-hole compat mode)"
        );
    } else {
        info!(
            bind_address = %bind_addr,
            dashboard_url = format!("{}://{}", scheme, bind_addr),
            api_url = format!("{}://{}{}", scheme, bind_addr, FERROUS_API_BASE),
            "Starting web server"
        );
    }

    let app = create_app(
        ferrous_state,
        pihole_state,
        cors_allowed_origins,
        metrics_enabled,
        doh,
    );

    let listener = bind_web_listener(bind_addr)?;
    if let Some(tls_cfg) = tls_config {
        info!("Web server started successfully (HTTPS)");
        web_tls::start_https_web_server(listener, app, tls_cfg).await?;
    } else {
        info!("Web server started successfully");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }

    Ok(())
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    if allowed_origins == ["*"] {
        return CorsLayer::permissive();
    }
    build_strict_cors(allowed_origins)
}

fn build_strict_cors(allowed_origins: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| o.parse().ok())
        .collect();
    CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
}

/// `utoipa-scalar`'s page template with Scalar and its fonts loaded from the
/// binary rather than jsDelivr and fonts.scalar.com, so `/docs` works offline.
const API_DOCS_HTML: &str = include_str!("../../../../web/static/api-docs.html");

/// An API's routes plus its `/openapi.json` spec and Scalar UI at `/docs`.
/// The spec names `base` as its server, so Scalar's "Try it" and generated
/// clients call the routes where they are mounted.
fn api_branch((router, mut spec): (Router, OpenApi), base: &str) -> Router {
    spec.servers = Some(vec![Server::new(base)]);
    let json = spec.clone();
    Router::new()
        .route(
            "/openapi.json",
            get(move || {
                let json = json.clone();
                async move { Json(json) }
            }),
        )
        .merge(Router::from(
            Scalar::with_url("/docs", spec).custom_html(API_DOCS_HTML),
        ))
        .merge(router)
}

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "application/javascript; charset=utf-8";
const SVG: &str = "image/svg+xml; charset=utf-8";
const WOFF2: &str = "font/woff2";

/// Mounts files embedded from `web/static`, one `url => (file, content type)`
/// row each, so a route cannot drift from the file it serves.
macro_rules! static_files {
    ($router:expr, { $($url:literal => ($file:literal, $mime:expr)),* $(,)? }) => {
        $router$(
            .route(
                $url,
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, $mime)],
                        include_str!(concat!("../../../../web/static/", $file)),
                    )
                }),
            )
        )*
    };
}

/// The third-party files in `web/static/vendor`, one `file => content type`
/// row each, embedded so the UI never needs internet access (#271).
macro_rules! vendor_files {
    ($($file:literal => $mime:expr),* $(,)?) => {
        &[$((
            $file,
            include_bytes!(concat!("../../../../web/static/vendor/", $file)),
            $mime,
        )),*]
    };
}

const VENDOR_FILES: &[(&str, &[u8], &str)] = vendor_files![
    "alpinejs-3.13.5.min.js" => JS,
    "chart.js-4.4.1.umd.js" => JS,
    "lucide-0.469.0.min.js" => JS,
    "scalar-api-reference-1.73.1.standalone.js" => JS,
    "tailwind-preflight-3.4.17.css" => CSS,
    "inter-v20/inter.css" => CSS,
    "inter-v20/inter-cyrillic-ext.woff2" => WOFF2,
    "inter-v20/inter-cyrillic.woff2" => WOFF2,
    "inter-v20/inter-greek-ext.woff2" => WOFF2,
    "inter-v20/inter-greek.woff2" => WOFF2,
    "inter-v20/inter-latin-ext.woff2" => WOFF2,
    "inter-v20/inter-latin.woff2" => WOFF2,
    "inter-v20/inter-vietnamese.woff2" => WOFF2,
];

const VENDOR_ROUTE: &str = "/static/vendor/{*file}";

/// Every UI language but English, the source text: one catalog per file in
/// `web/static/i18n`, all served as one script that `i18n.js` picks from.
macro_rules! i18n_catalogs {
    ($($file:literal),* $(,)?) => {
        concat!($(include_str!(concat!("../../../../web/static/i18n/", $file)), "\n"),*)
    };
}

const I18N_CATALOGS_JS: &str = i18n_catalogs!["fr.js", "zh-CN.js"];

/// Every vendored file name carries its upstream version, so a browser can
/// keep it for good instead of re-downloading it on each page.
async fn vendor_file_handler(Path(file): Path<String>) -> Response {
    match VENDOR_FILES.iter().find(|(name, _, _)| *name == file) {
        Some((_, body, mime)) => (
            [
                (header::CONTENT_TYPE, *mime),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            *body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The web app: both APIs, the UI files, `/metrics` and co-hosted DoH.
fn create_app(
    ferrous_state: AppState,
    pihole_state: Option<PiholeAppState>,
    cors_allowed_origins: &[String],
    metrics_enabled: bool,
    doh: Option<Arc<DohContext>>,
) -> Router {
    // Clone before the state is moved into the API router so the bare
    // `/metrics` route can carry its own copy.
    let metrics_state = metrics_enabled.then(|| ferrous_state.clone());
    let router = mount_apis(
        create_api_router_with_openapi(ferrous_state),
        pihole_state.map(create_pihole_router_with_openapi),
    );
    let mut app = static_files!(router, {
        "/static/shared.css" => ("shared.css", CSS),
        "/static/shared.js" => ("shared.js", JS),
        "/static/i18n.js" => ("i18n.js", JS),
        "/static/logo.svg" => ("logo.svg", SVG),
        "/static/dashboard.css" => ("dashboard.css", CSS),
        "/static/dashboard.js" => ("dashboard.js", JS),
        "/static/queries.css" => ("queries.css", CSS),
        "/static/queries.js" => ("queries.js", JS),
        "/static/cache-control.css" => ("cache-control.css", CSS),
        "/static/cache-control.js" => ("cache-control.js", JS),
        "/static/dnssec.css" => ("dnssec.css", CSS),
        "/static/dnssec.js" => ("dnssec.js", JS),
        "/static/clients.css" => ("clients.css", CSS),
        "/static/clients.js" => ("clients.js", JS),
        "/static/doh-ids.css" => ("doh-ids.css", CSS),
        "/static/doh-ids.js" => ("doh-ids.js", JS),
        "/static/groups.css" => ("groups.css", CSS),
        "/static/groups.js" => ("groups.js", JS),
        "/static/local-dns-settings.css" => ("local-dns-settings.css", CSS),
        "/static/local-dns-settings.js" => ("local-dns-settings.js", JS),
        "/static/settings.css" => ("settings.css", CSS),
        "/static/settings.js" => ("settings.js", JS),
        "/static/dns-filter.css" => ("dns-filter.css", CSS),
        "/static/dns-filter.js" => ("dns-filter.js", JS),
        "/static/block-services.css" => ("block-services.css", CSS),
        "/static/block-services.js" => ("block-services.js", JS),
        "/static/login.css" => ("login.css", CSS),
        "/static/login.js" => ("login.js", JS),
        "/" => ("index.html", HTML),
        "/login.html" => ("login.html", HTML),
        "/dashboard.html" => ("dashboard.html", HTML),
        "/queries.html" => ("queries.html", HTML),
        "/cache-control.html" => ("cache-control.html", HTML),
        "/dnssec.html" => ("dnssec.html", HTML),
        "/clients.html" => ("clients.html", HTML),
        "/doh-ids.html" => ("doh-ids.html", HTML),
        "/groups.html" => ("groups.html", HTML),
        "/local-dns-settings.html" => ("local-dns-settings.html", HTML),
        "/settings.html" => ("settings.html", HTML),
        "/dns-filter.html" => ("dns-filter.html", HTML),
        "/block-services.html" => ("block-services.html", HTML),
    })
    .route(VENDOR_ROUTE, get(vendor_file_handler))
    .route(
        "/i18n-catalogs.js",
        get(|| async { ([(header::CONTENT_TYPE, JS)], I18N_CATALOGS_JS) }),
    )
    .layer(CompressionLayer::new().gzip(true))
    .layer(build_cors_layer(cors_allowed_origins));

    // Bare unauthenticated `/metrics`, mounted outside the API nest (and thus
    // outside the auth layer) per the Prometheus scrape convention.
    if let Some(state) = metrics_state {
        app = app.merge(metrics_routes(state));
    }

    if let Some(doh) = doh {
        app = app
            .route("/dns-query", get(dns_query_handler).post(dns_query_handler))
            .route(
                "/dns-query/{client_id}",
                get(dns_query_with_id_handler).post(dns_query_with_id_handler),
            )
            .layer(axum::Extension(doh));
    }

    // Last, so it covers every route merged above.
    with_security_headers(app).layer(middleware::map_request(canonical_peer))
}

/// Both APIs, plus the `/ferrous-config.js` that tells the UI where the
/// Ferrous one is. Requests on the Ferrous API's old bases fall through to
/// a redirect.
fn mount_apis(ferrous: (Router, OpenApi), pihole: Option<(Router, OpenApi)>) -> Router {
    let pihole_compat = pihole.is_some();
    let mut router = Router::new().nest(FERROUS_API_BASE, api_branch(ferrous, FERROUS_API_BASE));
    if let Some(pihole) = pihole {
        router = router.nest(PIHOLE_API_BASE, api_branch(pihole, PIHOLE_API_BASE));
    }

    router
        .route("/ferrous-config.js", get(ferrous_config_js_handler))
        .fallback(move |OriginalUri(uri): OriginalUri| async move {
            redirect_legacy_api_base(&uri, pihole_compat)
        })
}

/// Sends a request on an old Ferrous API base to the same route under
/// `FERROUS_API_BASE`. A 307 keeps the method and body, and no browser caches
/// it: `/api` turns into the Pi-hole API once `pihole_compat` is on.
/// Anything else is a 404.
fn redirect_legacy_api_base(uri: &Uri, pihole_compat: bool) -> Response {
    match legacy_api_route(uri.path(), pihole_compat) {
        Some(route) => {
            let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
            Redirect::temporary(&format!("{FERROUS_API_BASE}{route}{query}")).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The route `path` asks for on an old Ferrous API base, if it is on one.
/// `/api` only counts while the Pi-hole API does not own it.
fn legacy_api_route(path: &str, pihole_compat: bool) -> Option<&str> {
    // v1 sits under the old `/ferrous/api` base: an unknown v1 route stays a
    // 404 instead of redirecting to `/v1/v1/...`.
    if route_under(path, FERROUS_API_BASE).is_some() {
        return None;
    }
    route_under(path, LEGACY_PIHOLE_MODE_API_BASE)
        .or_else(|| route_under(path, LEGACY_API_BASE).filter(|_| !pihole_compat))
}

/// The rest of `path` after `base`, when `path` is `base` or a route under it.
fn route_under<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    path.strip_prefix(base)
        .filter(|route| route.is_empty() || route.starts_with('/'))
}

/// Returns a small JS snippet that sets `window.FERROUS_API_BASE` and
/// `window.FERROUS_VERSION` at runtime.
///
/// The HTMLs are compiled into the binary via `include_str!` and cannot be
/// patched at runtime, so the frontend learns the API base here.
async fn ferrous_config_js_handler() -> impl IntoResponse {
    let version = env!("CARGO_PKG_VERSION");
    let body = format!(
        r#"window.FERROUS_API_BASE = "{FERROUS_API_BASE}";window.FERROUS_VERSION = "{version}";"#
    );
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use std::path::Path as FsPath;
    use tower::ServiceExt;

    fn vendor_request(file: &str) -> Request<Body> {
        Request::get(format!("/static/vendor/{file}"))
            .body(Body::empty())
            .unwrap()
    }

    fn files_under(dir: &FsPath, root: &FsPath, files: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files_under(&path, root, files);
            } else {
                let relative = path.strip_prefix(root).unwrap();
                files.push(relative.to_str().unwrap().replace('\\', "/"));
            }
        }
    }

    #[test]
    fn test_vendor_files_match_the_vendor_directory() {
        let root = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../../web/static/vendor");
        let mut on_disk = Vec::new();
        files_under(&root, &root, &mut on_disk);
        on_disk.retain(|file| file != "README.md" && !file.starts_with("LICENSES/"));
        on_disk.sort();

        let mut served: Vec<String> = VENDOR_FILES
            .iter()
            .map(|(name, _, _)| name.to_string())
            .collect();
        served.sort();

        assert_eq!(
            served, on_disk,
            "VENDOR_FILES and web/static/vendor list different files"
        );
    }

    #[tokio::test]
    async fn test_vendor_file_is_served_with_its_type_and_immutable_cache() {
        let router = Router::new().route(VENDOR_ROUTE, get(vendor_file_handler));

        let response = router
            .oneshot(vendor_request("inter-v20/inter-latin.woff2"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], WOFF2);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
    }

    #[tokio::test]
    async fn test_vendor_file_unknown_name_is_not_found() {
        let router = Router::new().route(VENDOR_ROUTE, get(vendor_file_handler));

        let response = router
            .oneshot(vendor_request("alpinejs-0.0.0.min.js"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_api_docs_load_scalar_from_the_binary() {
        let response = api_branch((Router::new(), OpenApi::default()), FERROUS_API_BASE)
            .oneshot(Request::get("/docs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let html = body_text(response).await;
        assert!(
            !html.contains(r#"src="http"#) && !html.contains(r#"href="http"#),
            "the API docs page fetches from a third-party host:\n{html}"
        );
        assert!(html.contains(r#"src="/static/vendor/scalar-api-reference-"#));
    }

    /// An API with one route, `GET|POST /ping`, that answers with its name.
    fn ping_api(name: &'static str) -> (Router, OpenApi) {
        let router = Router::new().route(
            "/ping",
            get(move || async move { name }).post(move || async move { name }),
        );
        (router, OpenApi::default())
    }

    /// The Pi-hole API's stand-in: `ping_api("pihole")` plus its own 404
    /// fallback, as the real router has.
    fn pihole_api() -> (Router, OpenApi) {
        let (router, spec) = ping_api("pihole");
        let router = router.fallback(|| async { (StatusCode::NOT_FOUND, "pihole not_found") });
        (router, spec)
    }

    async fn send(app: &Router, method: Method, uri: &str) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    async fn body_text(response: Response) -> String {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    fn location(response: &Response) -> &str {
        response.headers()[header::LOCATION].to_str().unwrap()
    }

    #[tokio::test]
    async fn test_ferrous_api_answers_at_v1_base_without_pihole_compat() {
        let app = mount_apis(ping_api("ferrous"), None);

        let response = send(&app, Method::GET, "/ferrous/api/v1/ping").await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_text(response).await, "ferrous");
    }

    #[tokio::test]
    async fn test_ferrous_api_answers_at_v1_base_with_pihole_compat() {
        let app = mount_apis(ping_api("ferrous"), Some(pihole_api()));

        let ferrous = send(&app, Method::GET, "/ferrous/api/v1/ping").await;
        let pihole = send(&app, Method::GET, "/api/ping").await;

        assert_eq!(ferrous.status(), StatusCode::OK);
        assert_eq!(body_text(ferrous).await, "ferrous");
        assert_eq!(pihole.status(), StatusCode::OK);
        assert_eq!(body_text(pihole).await, "pihole");
    }

    #[tokio::test]
    async fn test_old_api_base_redirects_to_v1_without_pihole_compat() {
        let app = mount_apis(ping_api("ferrous"), None);

        for (method, uri, expected) in [
            (
                Method::GET,
                "/api/ping?a=1&b=2",
                "/ferrous/api/v1/ping?a=1&b=2",
            ),
            (Method::POST, "/api/ping", "/ferrous/api/v1/ping"),
            (Method::GET, "/ferrous/api/ping", "/ferrous/api/v1/ping"),
        ] {
            let response = send(&app, method, uri).await;

            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT, "{uri}");
            assert_eq!(location(&response), expected, "{uri}");
        }
    }

    #[tokio::test]
    async fn test_old_ferrous_base_redirects_to_v1_with_pihole_compat() {
        let app = mount_apis(ping_api("ferrous"), Some(pihole_api()));

        let response = send(&app, Method::POST, "/ferrous/api/ping?x=1").await;

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location(&response), "/ferrous/api/v1/ping?x=1");
    }

    #[tokio::test]
    async fn test_pihole_api_base_is_never_redirected() {
        let app = mount_apis(ping_api("ferrous"), Some(pihole_api()));

        let unknown = send(&app, Method::GET, "/api/unknown").await;
        // `/api/` misses the Pi-hole router's catch-all and reaches ours.
        let bare = send(&app, Method::GET, "/api/").await;

        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_text(unknown).await, "pihole not_found");
        assert_eq!(bare.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_unknown_v1_paths_and_lookalike_prefixes_are_not_found() {
        for pihole in [None, Some(pihole_api())] {
            let app = mount_apis(ping_api("ferrous"), pihole);

            for uri in [
                "/ferrous/api/v1/unknown",
                "/ferrous/api/v1",
                "/apifoo",
                "/ferrous/apifoo",
            ] {
                let response = send(&app, Method::GET, uri).await;

                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            }
        }
    }

    #[tokio::test]
    async fn test_ferrous_config_js_points_the_ui_at_v1_in_every_mode() {
        for pihole in [None, Some(pihole_api())] {
            let app = mount_apis(ping_api("ferrous"), pihole);

            let response = send(&app, Method::GET, "/ferrous-config.js").await;

            assert!(
                body_text(response)
                    .await
                    .contains(r#"window.FERROUS_API_BASE = "/ferrous/api/v1";"#)
            );
        }
    }

    #[tokio::test]
    async fn test_openapi_specs_name_the_base_they_are_served_under() {
        let app = mount_apis(ping_api("ferrous"), Some(pihole_api()));

        for (uri, base) in [
            ("/ferrous/api/v1/openapi.json", "/ferrous/api/v1"),
            ("/api/openapi.json", "/api"),
        ] {
            let response = send(&app, Method::GET, uri).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");

            let spec: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
            assert_eq!(spec["servers"][0]["url"], base, "{uri}");
        }
    }

    #[test]
    fn test_shared_js_falls_back_to_the_ferrous_api_base() {
        let shared_js = include_str!("../../../../web/static/shared.js");

        assert!(shared_js.contains(&format!("window.FERROUS_API_BASE || '{FERROUS_API_BASE}'")));
    }
}
