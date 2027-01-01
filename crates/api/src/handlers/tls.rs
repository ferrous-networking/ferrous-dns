use crate::{
    dto::{GenerateQuery, TlsStatusResponse, TlsUploadResponse},
    errors::ApiError,
    state::AppState,
};
use axum::{
    Json,
    extract::{Multipart, Query, State},
};
use ferrous_dns_domain::{DomainError, config::WebTlsConfig};
use std::path::Path;
use tracing::info;

/// Copies the web TLS settings so no config lock is held across file I/O.
async fn web_tls_config(state: &AppState) -> WebTlsConfig {
    state.config.read().await.server.web_tls.clone()
}

/// GET /tls/status — returns certificate status information.
#[utoipa::path(
    get,
    path = "/tls/status",
    tag = "tls",
    responses(
        (status = 200, description = "TLS certificate status", body = TlsStatusResponse),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
pub async fn get_tls_status(State(state): State<AppState>) -> Json<TlsStatusResponse> {
    let web_tls = web_tls_config(&state).await;

    let status = state
        .tls_cert
        .get_status(&web_tls.tls_cert_path, &web_tls.tls_key_path)
        .await;

    Json(TlsStatusResponse {
        enabled: web_tls.enabled,
        cert_exists: status.cert_exists,
        key_exists: status.key_exists,
        cert_subject: status.cert_subject,
        cert_not_after: status.cert_not_after,
        cert_valid: status.cert_valid,
    })
}

/// POST /tls/upload — receives multipart with `cert` and `key` PEM files.
#[utoipa::path(
    post,
    path = "/tls/upload",
    tag = "tls",
    request_body(content_type = "multipart/form-data", content = String),
    responses(
        (status = 200, description = "Certificates uploaded", body = TlsUploadResponse),
        (status = 400, description = "Missing or invalid files"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
pub async fn upload_tls_certs(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<TlsUploadResponse>, ApiError> {
    let web_tls = web_tls_config(&state).await;

    let mut cert_data: Option<Vec<u8>> = None;
    let mut key_data: Option<Vec<u8>> = None;

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        ApiError(DomainError::InvalidInput(format!(
            "Invalid multipart body: {e}"
        )))
    })? {
        let name = field.name().unwrap_or("").to_string();
        match field.bytes().await {
            Ok(bytes) => match name.as_str() {
                "cert" => cert_data = Some(bytes.to_vec()),
                "key" => key_data = Some(bytes.to_vec()),
                _ => {}
            },
            Err(e) => {
                return Err(ApiError(DomainError::InvalidInput(format!(
                    "Failed to read field '{}': {}",
                    name, e
                ))));
            }
        }
    }

    let cert_bytes = cert_data.ok_or_else(|| {
        ApiError(DomainError::InvalidInput(
            "Missing 'cert' field in upload".into(),
        ))
    })?;

    let key_bytes = key_data.ok_or_else(|| {
        ApiError(DomainError::InvalidInput(
            "Missing 'key' field in upload".into(),
        ))
    })?;

    state
        .tls_cert
        .save_certificates(
            &cert_bytes,
            &key_bytes,
            &web_tls.tls_cert_path,
            &web_tls.tls_key_path,
        )
        .await?;

    state.mark_restart_pending();
    info!("TLS certificate and key uploaded successfully");

    Ok(Json(TlsUploadResponse {
        success: true,
        message: "Certificate and key uploaded successfully".to_string(),
        restart_required: true,
    }))
}

/// POST /tls/generate — generates a self-signed certificate.
#[utoipa::path(
    post,
    path = "/tls/generate",
    tag = "tls",
    params(GenerateQuery),
    responses(
        (status = 200, description = "Self-signed certificate generated", body = TlsUploadResponse),
        (status = 400, description = "Files already exist (use ?force=true)"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
pub async fn generate_self_signed(
    State(state): State<AppState>,
    Query(query): Query<GenerateQuery>,
) -> Result<Json<TlsUploadResponse>, ApiError> {
    let WebTlsConfig {
        tls_cert_path,
        tls_key_path,
        ..
    } = web_tls_config(&state).await;

    if !query.force && Path::new(&tls_cert_path).exists() && Path::new(&tls_key_path).exists() {
        return Err(ApiError(DomainError::InvalidInput(
            "Certificate files already exist. Use ?force=true to overwrite.".into(),
        )));
    }

    state
        .tls_cert
        .generate_self_signed(&tls_cert_path, &tls_key_path)
        .await?;

    state.mark_restart_pending();
    info!("Self-signed TLS certificate generated successfully");

    Ok(Json(TlsUploadResponse {
        success: true,
        message: "Self-signed certificate generated successfully".to_string(),
        restart_required: true,
    }))
}
