use super::auth::{
    cookie_value, error_response, json_response, require_secure_transport, security_headers,
    AdminHttpMode,
};
use crate::{AdminAuthService, Error, MetricRange, MetricsService};
use axum::{
    body::Body,
    extract::{Query, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use chrono::Utc;
use http::{HeaderMap, Request};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
struct MetricsHttpState {
    metrics: Arc<MetricsService>,
    auth: Arc<AdminAuthService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeQuery {
    range: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeseriesQuery {
    range: String,
    bucket: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionsQuery {
    page: Option<u32>,
    page_size: Option<u32>,
}

pub fn router(metrics: Arc<MetricsService>, auth: Arc<AdminAuthService>) -> Router {
    router_with_mode(metrics, auth, AdminHttpMode::ProxyHttps)
}

pub fn router_with_mode(
    metrics: Arc<MetricsService>,
    auth: Arc<AdminAuthService>,
    mode: AdminHttpMode,
) -> Router {
    let state = MetricsHttpState { metrics, auth };
    router_inner(state, mode, true)
}

pub(crate) fn router_for_assembly(
    metrics: Arc<MetricsService>,
    auth: Arc<AdminAuthService>,
    mode: AdminHttpMode,
) -> Router {
    let state = MetricsHttpState { metrics, auth };
    router_inner(state, mode, false)
}

fn router_inner(state: MetricsHttpState, mode: AdminHttpMode, fallback: bool) -> Router {
    let router = Router::new()
        .route("/api/v1/metrics/summary", get(summary))
        .route("/api/v1/metrics/timeseries", get(timeseries))
        .route("/api/v1/sessions", get(sessions))
        .with_state(state.clone());
    let router = if fallback {
        router.fallback(not_found)
    } else {
        router
    };
    router
        .layer(middleware::from_fn_with_state(state, authorize))
        .layer(middleware::from_fn_with_state(
            mode,
            require_secure_transport,
        ))
        .layer(middleware::from_fn(security_headers))
}

async fn authorize(
    State(state): State<MetricsHttpState>,
    headers: HeaderMap,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(token) = cookie_value(&headers) else {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    };
    if state.auth.session(&token).is_err() {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    }
    next.run(request).await
}

async fn summary(
    State(state): State<MetricsHttpState>,
    query: Result<Query<RangeQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid query"),
    };
    let range = match query.range.parse::<MetricRange>() {
        Ok(range) => range,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid range"),
    };
    match state.metrics.summary(range, Utc::now()) {
        Ok(summary) => json_response(StatusCode::OK, &summary),
        Err(error) => metrics_error(error),
    }
}

async fn timeseries(
    State(state): State<MetricsHttpState>,
    query: Result<Query<TimeseriesQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid query"),
    };
    let range = match query.range.parse::<MetricRange>() {
        Ok(range) => range,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid range"),
    };
    if query.bucket != "auto" {
        return error_response(StatusCode::BAD_REQUEST, "invalid bucket");
    }
    match state.metrics.timeseries(range, Utc::now()) {
        Ok(timeseries) => json_response(StatusCode::OK, &timeseries),
        Err(error) => metrics_error(error),
    }
}

async fn sessions(
    State(state): State<MetricsHttpState>,
    query: Result<Query<SessionsQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid query"),
    };
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(20);
    match state.metrics.sessions(page, page_size) {
        Ok(history) => json_response(StatusCode::OK, &history),
        Err(error) => metrics_error(error),
    }
}

async fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not found")
}

fn metrics_error(error: Error) -> Response {
    match error {
        Error::InvalidMetricRange
        | Error::InvalidPagination
        | Error::InvalidRetention
        | Error::InvalidControlRequest => error_response(StatusCode::BAD_REQUEST, "invalid query"),
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}
