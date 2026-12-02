use crate::{
    dto::{PaginatedQueries, QueryParams, QueryResponse},
    errors::ApiError,
    state::AppState,
    utils::period_hours,
};
use axum::{
    extract::{Query, State},
    Json,
};
use ferrous_dns_application::ports::PageAt;
use ferrous_dns_application::use_cases::{PagedQueryInput, MAX_QUERY_PAGE_LIMIT};
use ferrous_dns_domain::{DnssecStatusFilter, QueryLogOrder, QueryLogSort};
use tracing::{debug, instrument};

#[utoipa::path(
    get,
    path = "/queries",
    tag = "queries",
    params(QueryParams),
    responses(
        (status = 200, description = "Paginated DNS query log", body = PaginatedQueries),
        (status = 400, description = "Invalid query parameter"),
        (status = 500, description = "Internal error"),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
#[instrument(skip(state), name = "api_get_queries")]
pub async fn get_queries(
    State(state): State<AppState>,
    Query(params): Query<QueryParams>,
) -> Result<Json<PaginatedQueries>, ApiError> {
    debug!(
        period = %params.period,
        limit = params.limit,
        offset = params.offset,
        cursor = params.cursor,
        domain = ?params.domain,
        category = ?params.category,
        client = ?params.client,
        record_type = ?params.record_type,
        upstream = ?params.upstream,
        dnssec_status = ?params.dnssec_status,
        protocol = ?params.protocol,
        cookie = ?params.cookie,
        min_response_ms = ?params.min_response_ms,
        sort = ?params.sort,
        order = ?params.order,
        "Fetching recent queries"
    );

    let period_hours = period_hours(&params.period);
    let dnssec_status = params
        .dnssec_status
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::parse::<DnssecStatusFilter>)
        .transpose()?;

    let sort = params
        .sort
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::parse::<QueryLogSort>)
        .transpose()?
        .unwrap_or_default();
    let order = params
        .order
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::parse::<QueryLogOrder>)
        .transpose()?
        .unwrap_or_default();
    if sort == QueryLogSort::Time && order == QueryLogOrder::Asc {
        return Err(ferrous_dns_domain::DomainError::InvalidInput(
            "order=asc requires sort=response_time; time sorting remains newest first".to_string(),
        )
        .into());
    }
    if sort == QueryLogSort::ResponseTime && params.cursor.is_some() {
        return Err(ferrous_dns_domain::DomainError::InvalidInput(
            "cursor paging is not supported with response_time sorting; use offset".to_string(),
        )
        .into());
    }
    let min_response_time_us = params
        .min_response_ms
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(parse_min_response_ms)
        .transpose()?;

    let limit = params.limit.clamp(1, MAX_QUERY_PAGE_LIMIT);
    let (page, offset) = match params.cursor {
        Some(cursor) => (PageAt::Cursor(cursor), 0),
        None => (PageAt::Offset(params.offset), params.offset),
    };
    let input = PagedQueryInput {
        limit,
        page,
        period_hours,
        domain: params.domain.as_deref(),
        category: params.category.as_deref(),
        client: params.client.as_deref(),
        record_type: params.record_type.as_deref(),
        upstream: params.upstream.as_deref(),
        dnssec_status,
        dns64: params.dns64,
        protocol: params.protocol.as_deref(),
        cookie: params.cookie.as_deref(),
        min_response_time_us,
        sort,
        order,
        ..Default::default()
    };

    let result = state.query.get_queries.execute_paged(&input).await?;

    let data: Vec<QueryResponse> = result
        .queries
        .into_iter()
        .map(|q| QueryResponse {
            id: q.id.unwrap_or_default(),
            timestamp: q.timestamp.unwrap_or_default(),
            domain: q.domain,
            client: q.client_ip.to_string(),
            client_hostname: q.client_hostname,
            record_type: q.record_type.as_str(),
            blocked: q.blocked,
            response_time_us: q.response_time_us,
            cache_hit: q.cache_hit,
            cache_refresh: q.cache_refresh,
            dnssec_status: q.dnssec_status.map(|s| s.as_str()),
            dns64_synthesized: q.dns64_synthesized,
            answers: q
                .answers
                .map(|a| a.iter().map(|ip| ip.to_string()).collect())
                .unwrap_or_default(),
            upstream_server: q.upstream_server,
            upstream_pool: q.upstream_pool,
            query_source: q.query_source.as_str(),
            protocol: q.protocol.map(|p| p.as_str()),
            block_source: q.block_source.map(|s| s.to_str()),
            response_status: q.response_status,
            coalesced: q.coalesced.map(|role| role.as_str()),
            cookie: q.cookie.map(|status| status.as_str()),
            group_id: q.group_id,
            doh_client_id: q.doh_client_id,
        })
        .collect();

    debug!(
        count = data.len(),
        records_total = result.records_total,
        records_filtered = result.records_filtered,
        next_cursor = result.next_cursor,
        "Queries retrieved successfully"
    );

    Ok(Json(PaginatedQueries {
        data,
        total: result.records_filtered,
        records_total: result.records_total,
        limit,
        offset,
        next_cursor: result.next_cursor,
    }))
}

/// Parses a non-negative finite millisecond threshold in exact base-10 and
/// converts it to an inclusive integer microsecond lower bound via ceiling
/// (`response_time_us >= ceil(ms * 1000)`), avoiding float rounding drift and
/// underflow.
fn parse_min_response_ms(value: &str) -> Result<i64, ferrous_dns_domain::DomainError> {
    let invalid = || {
        ferrous_dns_domain::DomainError::InvalidInput(
            "min_response_ms must be a non-negative finite number".to_string(),
        )
    };
    let too_large = || {
        ferrous_dns_domain::DomainError::InvalidInput("min_response_ms is too large".to_string())
    };

    if value.is_empty() || !value.is_ascii() {
        return Err(invalid());
    }

    let (negative, rest) = if let Some(stripped) = value.strip_prefix('-') {
        (true, stripped)
    } else if let Some(stripped) = value.strip_prefix('+') {
        (false, stripped)
    } else {
        (false, value)
    };

    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };

    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => {
            let frac = &mantissa[idx + 1..];
            if frac.contains('.') {
                return Err(invalid());
            }
            (&mantissa[..idx], frac)
        }
        None => (mantissa, ""),
    };

    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }

    // Parse optional scientific-notation exponent; clamp extreme overflow/underflow
    // only after validating every digit so malformed exponents still return 400.
    enum Exp {
        Value(i128),
        PosOverflow,
        NegOverflow,
    }
    let exp = match exp_part {
        None => Exp::Value(0),
        Some(raw_exp) => {
            let (exp_neg, exp_digits) = if let Some(s) = raw_exp.strip_prefix('-') {
                (true, s)
            } else if let Some(s) = raw_exp.strip_prefix('+') {
                (false, s)
            } else {
                (false, raw_exp)
            };
            if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let trimmed_exp = exp_digits.trim_start_matches('0');
            if trimmed_exp.is_empty() {
                Exp::Value(0)
            } else if trimmed_exp.len() > 18 {
                if exp_neg {
                    Exp::NegOverflow
                } else {
                    Exp::PosOverflow
                }
            } else {
                let mag = trimmed_exp.parse::<i128>().map_err(|_| invalid())?;
                Exp::Value(if exp_neg { -mag } else { mag })
            }
        }
    };

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let trimmed_leading = digits.trim_start_matches('0');
    if trimmed_leading.is_empty() {
        return Ok(0);
    }
    if negative {
        return Err(invalid());
    }

    let trimmed = trimmed_leading.trim_end_matches('0');
    let trailing_zeros = (trimmed_leading.len() - trimmed.len()) as i128;

    let scale = match exp {
        Exp::PosOverflow => return Err(too_large()),
        Exp::NegOverflow => return Ok(1),
        Exp::Value(e) => e + 3 - (frac_part.len() as i128) + trailing_zeros,
    };

    let max_us = i64::MAX as u128;
    if scale >= 0 {
        let total_digits = (trimmed.len() as i128) + scale;
        if total_digits > 19 {
            return Err(too_large());
        }
        let base = trimmed.parse::<u128>().map_err(|_| too_large())?;
        let factor = 10_u128.pow(scale as u32);
        let value_us = base.checked_mul(factor).ok_or_else(too_large)?;
        if value_us > max_us {
            return Err(too_large());
        }
        Ok(value_us as i64)
    } else {
        // `trimmed` has no trailing zeros, so every shift past the decimal point
        // leaves a strictly positive fractional remainder -> ceiling adds 1.
        let shift = -scale;
        if shift >= trimmed.len() as i128 {
            return Ok(1);
        }
        let split = trimmed.len() - (shift as usize);
        let whole_str = &trimmed[..split];
        if whole_str.len() > 19 {
            return Err(too_large());
        }
        let whole = whole_str.parse::<u128>().map_err(|_| too_large())?;
        let ceiled = whole.checked_add(1).ok_or_else(too_large)?;
        if ceiled > max_us {
            return Err(too_large());
        }
        Ok(ceiled as i64)
    }
}
