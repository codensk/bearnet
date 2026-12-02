use crate::{
    AuthorizationDecision, AuthorizationService, ControlSessionId, DataPlaneEventCounters, Error,
    Heartbeat, OpenSession, SessionTransport,
};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::post,
    Json, Router,
};
use bearnet_protocol::ProfileId;
use http::{
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
    HeaderMap, HeaderValue, Request,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 4 * 1024;

#[derive(Clone)]
struct ServiceToken([u8; 32]);

pub fn router(service: Arc<AuthorizationService>, service_token: String) -> Router {
    router_inner(service, service_token, true)
}

pub(crate) fn router_for_assembly(
    service: Arc<AuthorizationService>,
    service_token: String,
) -> Router {
    router_inner(service, service_token, false)
}

fn router_inner(
    service: Arc<AuthorizationService>,
    service_token: String,
    fallback: bool,
) -> Router {
    let token = ServiceToken(Sha256::digest(service_token.as_bytes()).into());
    let router = Router::new()
        .route("/internal/v1/sessions/open", post(open))
        .route("/internal/v1/sessions/{id}/heartbeat", post(heartbeat))
        .route("/internal/v1/sessions/{id}/close", post(close))
        .route("/internal/v1/metrics/events", post(events))
        .with_state(service);
    let router = if fallback {
        router.fallback(not_found)
    } else {
        router
    };
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(token, authorize))
}

async fn authorize(
    State(expected): State<ServiceToken>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let loopback = request
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .is_some_and(|peer| peer.0.ip().is_loopback());
    if !loopback || !valid_token(request.headers(), &expected) {
        return error_response(StatusCode::UNAUTHORIZED, "authentication required");
    }
    next.run(request).await
}

fn valid_token(headers: &HeaderMap, expected: &ServiceToken) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some(provided) = value
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    let provided = Sha256::digest(provided.as_bytes());
    bool::from(provided.as_slice().ct_eq(expected.0.as_slice()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenBody {
    profile_id: Uuid,
    request_id: Uuid,
    transport: SessionTransport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatBody {
    request_id: Uuid,
    ip_bytes_in_delta: u64,
    ip_bytes_out_delta: u64,
}

async fn open(
    State(service): State<Arc<AuthorizationService>>,
    payload: Result<Json<OpenBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(body) = match payload {
        Ok(body) => body,
        Err(rejection) => return json_rejection(rejection),
    };
    match service.open(OpenSession {
        profile_id: ProfileId(body.profile_id),
        request_id: body.request_id,
        transport: body.transport,
    }) {
        Ok(decision) => decision_response(decision),
        Err(error) => control_error(error),
    }
}

async fn heartbeat(
    State(service): State<Arc<AuthorizationService>>,
    Path(id): Path<String>,
    payload: Result<Json<HeartbeatBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(body) = match payload {
        Ok(body) => body,
        Err(rejection) => return json_rejection(rejection),
    };
    let request = match heartbeat_request(&id, body) {
        Ok(request) => request,
        Err(error) => return control_error(error),
    };
    match service.heartbeat(request) {
        Ok(decision) => decision_response(decision),
        Err(error) => control_error(error),
    }
}

async fn close(
    State(service): State<Arc<AuthorizationService>>,
    Path(id): Path<String>,
    payload: Result<Json<HeartbeatBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(body) = match payload {
        Ok(body) => body,
        Err(rejection) => return json_rejection(rejection),
    };
    let request = match heartbeat_request(&id, body) {
        Ok(request) => request,
        Err(error) => return control_error(error),
    };
    match service.close(request) {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(error) => control_error(error),
    }
}

fn heartbeat_request(id: &str, body: HeartbeatBody) -> crate::Result<Heartbeat> {
    let id = Uuid::parse_str(id).map_err(|_| Error::InvalidControlRequest)?;
    Ok(Heartbeat {
        control_session_id: ControlSessionId(id),
        request_id: body.request_id,
        ip_bytes_in_delta: body.ip_bytes_in_delta,
        ip_bytes_out_delta: body.ip_bytes_out_delta,
    })
}

async fn events(
    State(service): State<Arc<AuthorizationService>>,
    payload: Result<Json<DataPlaneEventCounters>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(body) = match payload {
        Ok(body) => body,
        Err(rejection) => return json_rejection(rejection),
    };
    match service.record_events(body) {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(error) => control_error(error),
    }
}

async fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not found")
}

fn json_rejection(rejection: axum::extract::rejection::JsonRejection) -> Response {
    let status = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    error_response(status, "invalid request")
}

fn control_error(error: Error) -> Response {
    match error {
        Error::InvalidControlRequest => error_response(StatusCode::BAD_REQUEST, "invalid request"),
        Error::ControlRequestConflict => error_response(
            StatusCode::CONFLICT,
            "request conflicts with its idempotency key",
        ),
        Error::ControlSessionNotFound => error_response(StatusCode::NOT_FOUND, "session not found"),
        Error::ControlSessionClosed => error_response(StatusCode::CONFLICT, "session is closed"),
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

fn decision_response(decision: AuthorizationDecision) -> Response {
    json_response(StatusCode::OK, &decision)
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_response(status, &serde_json::json!({"error": message}))
}

fn json_response(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => {
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = status;
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
