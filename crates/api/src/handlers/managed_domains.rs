use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::Json,
};
use ferrous_dns_application::ports::{ManagedDomainUpdate, NewManagedDomain};
use ferrous_dns_application::use_cases::{
    BulkNewManagedDomains, ManagedDomainGroupUpdate, SaveManagedDomainGroup,
};
use ferrous_dns_domain::DomainError;
use std::time::Duration;
use tracing::debug;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    dto::{
        BulkCreateManagedDomainsRequest, BulkCreateManagedDomainsResponse, BulkEntryResponse,
        CreateManagedDomainRequest, DeleteManagedDomainGroupQuery,
        DeleteManagedDomainGroupResponse, GroupSaveEntryResponse, ManagedDomainGroupQuery,
        ManagedDomainGroupResponse, ManagedDomainQuery, ManagedDomainResponse,
        PaginatedManagedDomainGroups, PaginatedManagedDomains, SaveManagedDomainGroupRequest,
        SaveManagedDomainGroupResponse, UpdateManagedDomainGroupRequest,
        UpdateManagedDomainGroupResponse, UpdateManagedDomainRequest,
        managed_domain::{parse_action, parse_block_mode, parse_record_type},
    },
    errors::ApiError,
    state::AppState,
};

/// Upper bound on how many managed domains a single listing request may return.
const MAX_MANAGED_DOMAINS_LIMIT: u32 = 1_000;

/// Upper bound on how many domains a single bulk or group-save request may
/// carry.
const MAX_BULK_MANAGED_DOMAINS: usize = 10_000;

/// Body size a bulk or group-save request may take: room for
/// `MAX_BULK_MANAGED_DOMAINS` domains of 253 characters, past axum's 2 MB
/// default.
const MAX_BULK_BODY_BYTES: usize = 3 * 1024 * 1024;

pub fn routes() -> OpenApiRouter<AppState> {
    let (schemas, paths, bulk) = routes!(bulk_create_managed_domains);
    let (save_schemas, save_paths, save) = routes!(save_managed_domain_group);
    OpenApiRouter::new()
        .routes(routes!(get_all_managed_domains, create_managed_domain))
        .routes((
            schemas,
            paths,
            bulk.layer(DefaultBodyLimit::max(MAX_BULK_BODY_BYTES)),
        ))
        .routes(routes!(
            get_managed_domain_groups,
            update_managed_domain_group,
            delete_managed_domain_group
        ))
        .routes((
            save_schemas,
            save_paths,
            save.layer(DefaultBodyLimit::max(MAX_BULK_BODY_BYTES)),
        ))
        .routes(routes!(
            get_managed_domain_by_id,
            update_managed_domain,
            delete_managed_domain
        ))
}

#[utoipa::path(
    get,
    path = "/managed-domains",
    tag = "blocking",
    params(ManagedDomainQuery),
    responses(
        (status = 200, description = "Paginated managed domains", body = PaginatedManagedDomains),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn get_all_managed_domains(
    State(state): State<AppState>,
    Query(params): Query<ManagedDomainQuery>,
) -> Result<Json<PaginatedManagedDomains>, ApiError> {
    let limit = params.limit.clamp(1, MAX_MANAGED_DOMAINS_LIMIT);
    let search = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (domains, total) = state
        .blocking
        .get_managed_domains
        .get_all_paged(limit, params.offset, search)
        .await?;
    debug!(
        count = domains.len(),
        total, "Managed domains retrieved successfully"
    );
    Ok(Json(PaginatedManagedDomains {
        data: domains
            .into_iter()
            .map(ManagedDomainResponse::from_domain)
            .collect(),
        total,
        limit,
        offset: params.offset,
    }))
}

#[utoipa::path(
    get,
    path = "/managed-domains/{id}",
    tag = "blocking",
    params(("id" = i64, Path, description = "Managed domain ID")),
    responses(
        (status = 200, description = "Managed domain detail", body = ManagedDomainResponse),
        (status = 404, description = "Managed domain not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn get_managed_domain_by_id(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<ManagedDomainResponse>, ApiError> {
    let domain = state
        .blocking
        .get_managed_domains
        .get_by_id(id)
        .await?
        .ok_or(ApiError(DomainError::ManagedDomainNotFound(id)))?;
    Ok(Json(ManagedDomainResponse::from_domain(domain)))
}

#[utoipa::path(
    post,
    path = "/managed-domains",
    tag = "blocking",
    request_body = CreateManagedDomainRequest,
    responses(
        (status = 201, description = "Managed domain created", body = ManagedDomainResponse),
        (status = 400, description = "Invalid input"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn create_managed_domain(
    State(state): State<AppState>,
    Json(req): Json<CreateManagedDomainRequest>,
) -> Result<(StatusCode, Json<ManagedDomainResponse>), ApiError> {
    let action = parse_action(&req.action)?;
    let record_type = req
        .record_type
        .as_deref()
        .map(parse_record_type)
        .transpose()?;
    let block_mode = req
        .block_mode
        .as_deref()
        .map(parse_block_mode)
        .transpose()?;

    let domain = state
        .blocking
        .create_managed_domain
        .execute(NewManagedDomain {
            name: req.name,
            domain: req.domain,
            action,
            group_id: req.group_id.unwrap_or(1),
            comment: req.comment,
            enabled: req.enabled.unwrap_or(true),
            expires_in: req.expires_in_secs.map(Duration::from_secs),
            record_type,
            block_mode,
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(ManagedDomainResponse::from_domain(domain)),
    ))
}

#[utoipa::path(
    post,
    path = "/managed-domains/bulk",
    tag = "blocking",
    request_body = BulkCreateManagedDomainsRequest,
    responses(
        (status = 200, description = "One result per domain, in request order", body = BulkCreateManagedDomainsResponse),
        (status = 400, description = "Invalid action, name, comment, record type, block mode, or no domains or more than 10000"),
        (status = 404, description = "Group not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn bulk_create_managed_domains(
    State(state): State<AppState>,
    Json(req): Json<BulkCreateManagedDomainsRequest>,
) -> Result<Json<BulkCreateManagedDomainsResponse>, ApiError> {
    let action = parse_action(&req.action)?;
    let record_type = req
        .record_type
        .as_deref()
        .map(parse_record_type)
        .transpose()?;
    let block_mode = req
        .block_mode
        .as_deref()
        .map(parse_block_mode)
        .transpose()?;
    if req.domains.is_empty() || req.domains.len() > MAX_BULK_MANAGED_DOMAINS {
        return Err(ApiError(DomainError::InvalidInput(format!(
            "domains must list 1 to {MAX_BULK_MANAGED_DOMAINS} entries"
        ))));
    }

    let results = state
        .blocking
        .bulk_create_managed_domains
        .execute(BulkNewManagedDomains {
            domains: req.domains,
            action,
            group_id: req.group_id.unwrap_or(1),
            comment: req.comment,
            enabled: req.enabled.unwrap_or(true),
            name: req.name,
            record_type,
            block_mode,
        })
        .await?;

    Ok(Json(BulkCreateManagedDomainsResponse {
        results: results
            .into_iter()
            .map(BulkEntryResponse::from_result)
            .collect(),
    }))
}

#[utoipa::path(
    put,
    path = "/managed-domains/{id}",
    tag = "blocking",
    params(("id" = i64, Path, description = "Managed domain ID")),
    request_body = UpdateManagedDomainRequest,
    responses(
        (status = 200, description = "Managed domain updated", body = ManagedDomainResponse),
        (status = 404, description = "Managed domain not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn update_managed_domain(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateManagedDomainRequest>,
) -> Result<Json<ManagedDomainResponse>, ApiError> {
    let action = req.action.as_deref().map(parse_action).transpose()?;
    let record_type = req
        .record_type
        .as_ref()
        .map(|inner| inner.as_deref().map(parse_record_type).transpose())
        .transpose()?;
    let block_mode = req
        .block_mode
        .as_ref()
        .map(|inner| inner.as_deref().map(parse_block_mode).transpose())
        .transpose()?;

    let domain = state
        .blocking
        .update_managed_domain
        .execute(
            id,
            ManagedDomainUpdate {
                name: req.name,
                domain: req.domain,
                action,
                group_id: req.group_id,
                comment: req.comment,
                enabled: req.enabled,
                record_type,
                block_mode,
            },
        )
        .await?;

    Ok(Json(ManagedDomainResponse::from_domain(domain)))
}

#[utoipa::path(
    delete,
    path = "/managed-domains/{id}",
    tag = "blocking",
    params(("id" = i64, Path, description = "Managed domain ID")),
    responses(
        (status = 204, description = "Managed domain deleted"),
        (status = 404, description = "Managed domain not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn delete_managed_domain(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.blocking.delete_managed_domain.execute(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/managed-domains/groups",
    tag = "blocking",
    params(ManagedDomainGroupQuery),
    responses(
        (status = 200, description = "Paginated managed domain groups", body = PaginatedManagedDomainGroups),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn get_managed_domain_groups(
    State(state): State<AppState>,
    Query(params): Query<ManagedDomainGroupQuery>,
) -> Result<Json<PaginatedManagedDomainGroups>, ApiError> {
    let limit = params.limit.clamp(1, MAX_MANAGED_DOMAINS_LIMIT);
    let search = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (groups, total) = state
        .blocking
        .get_managed_domains
        .get_groups_paged(limit, params.offset, search)
        .await?;
    debug!(
        count = groups.len(),
        total, "Managed domain groups retrieved successfully"
    );
    Ok(Json(PaginatedManagedDomainGroups {
        data: groups
            .into_iter()
            .map(ManagedDomainGroupResponse::from_group)
            .collect(),
        total,
        limit,
        offset: params.offset,
    }))
}

#[utoipa::path(
    patch,
    path = "/managed-domains/groups",
    tag = "blocking",
    request_body = UpdateManagedDomainGroupRequest,
    responses(
        (status = 200, description = "Group updated", body = UpdateManagedDomainGroupResponse),
        (status = 400, description = "Invalid input, or neither enabled nor a target group sent"),
        (status = 404, description = "Target group not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn update_managed_domain_group(
    State(state): State<AppState>,
    Json(req): Json<UpdateManagedDomainGroupRequest>,
) -> Result<Json<UpdateManagedDomainGroupResponse>, ApiError> {
    let changed = state
        .blocking
        .update_managed_domain_group
        .execute(ManagedDomainGroupUpdate {
            name: req.name,
            group_id: req.group_id,
            enabled: req.enabled,
            target_group_id: req.target_group_id,
        })
        .await?;
    Ok(Json(UpdateManagedDomainGroupResponse { changed }))
}

#[utoipa::path(
    delete,
    path = "/managed-domains/groups",
    tag = "blocking",
    params(DeleteManagedDomainGroupQuery),
    responses(
        (status = 200, description = "Group deleted", body = DeleteManagedDomainGroupResponse),
        (status = 400, description = "Invalid input"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn delete_managed_domain_group(
    State(state): State<AppState>,
    Query(params): Query<DeleteManagedDomainGroupQuery>,
) -> Result<Json<DeleteManagedDomainGroupResponse>, ApiError> {
    let deleted = state
        .blocking
        .delete_managed_domain_group
        .execute(&params.name, params.group_id)
        .await?;
    Ok(Json(DeleteManagedDomainGroupResponse { deleted }))
}

#[utoipa::path(
    put,
    path = "/managed-domains/groups/domains",
    tag = "blocking",
    request_body = SaveManagedDomainGroupRequest,
    responses(
        (status = 200, description = "One result per domain the save asked for", body = SaveManagedDomainGroupResponse),
        (status = 400, description = "Invalid name, group, action, record type, block mode, or no domains or more than 10000"),
        (status = 404, description = "Group not found"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
async fn save_managed_domain_group(
    State(state): State<AppState>,
    Json(req): Json<SaveManagedDomainGroupRequest>,
) -> Result<Json<SaveManagedDomainGroupResponse>, ApiError> {
    if req.domains.is_empty() || req.domains.len() > MAX_BULK_MANAGED_DOMAINS {
        return Err(ApiError(DomainError::InvalidInput(format!(
            "domains must list 1 to {MAX_BULK_MANAGED_DOMAINS} entries"
        ))));
    }
    let action = req.action.as_deref().map(parse_action).transpose()?;
    let record_type = req
        .record_type
        .as_ref()
        .map(|inner| inner.as_deref().map(parse_record_type).transpose())
        .transpose()?;
    let block_mode = req
        .block_mode
        .as_ref()
        .map(|inner| inner.as_deref().map(parse_block_mode).transpose())
        .transpose()?;

    let report = state
        .blocking
        .save_managed_domain_group
        .execute(SaveManagedDomainGroup {
            name: req.name,
            group_id: req.group_id,
            domains: req.domains,
            action,
            enabled: req.enabled,
            comment: req.comment,
            record_type,
            block_mode,
        })
        .await?;

    Ok(Json(SaveManagedDomainGroupResponse {
        results: report
            .results
            .into_iter()
            .map(GroupSaveEntryResponse::from_result)
            .collect(),
        removed: report.removed,
        updated: report.updated,
    }))
}
