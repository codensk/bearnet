use crate::{
    AdminAuthService, BootstrapBeginRequest, BootstrapConfirmRequest, Error, LoginRequest,
};
use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use http::{
    header::{
        CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, REFERRER_POLICY, SET_COOKIE,
        X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    },
    HeaderMap, HeaderValue, Request,
};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const SESSION_COOKIE: &str = "bearnet_admin_session";
const CSRF_HEADER: &str = "x-csrf-token";
const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub enum AdminHttpMode {
    ProxyHttps,
    LoopbackTest,
}

#[derive(Clone, Copy)]
struct AuthSource(IpAddr);

pub fn router(service: Arc<AdminAuthService>) -> Router {
    router_with_mode(service, AdminHttpMode::ProxyHttps)
}

pub fn router_with_mode(service: Arc<AdminAuthService>, mode: AdminHttpMode) -> Router {
    router_inner(service, mode, true)
}

pub(crate) fn router_for_assembly(service: Arc<AdminAuthService>, mode: AdminHttpMode) -> Router {
    router_inner(service, mode, false)
}

fn router_inner(service: Arc<AdminAuthService>, mode: AdminHttpMode, fallback: bool) -> Router {
    let router = Router::new()
        .route("/api/v1/auth/bootstrap/begin", post(bootstrap_begin))
        .route("/api/v1/auth/bootstrap/confirm", post(bootstrap_confirm))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/session", get(session))
        .with_state(service);
    let router = if fallback {
        router.fallback(not_found)
    } else {
        router
    };
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            mode,
            require_secure_transport,
        ))
        .layer(middleware::from_fn(security_headers))
}

async fn bootstrap_begin(
    State(service): State<Arc<AdminAuthService>>,
    payload: Result<Json<BootstrapBeginRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match service.bootstrap_begin(&request.username) {
        Ok(bootstrap) => json_response(StatusCode::CREATED, &bootstrap),
        Err(error) => auth_error(error),
    }
}

async fn bootstrap_confirm(
    State(service): State<Arc<AdminAuthService>>,
    payload: Result<Json<BootstrapConfirmRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match service.bootstrap_confirm(request) {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(error) => auth_error(error),
    }
}

async fn login(
    State(service): State<Arc<AdminAuthService>>,
    Extension(AuthSource(source_ip)): Extension<AuthSource>,
    payload: Result<Json<LoginRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match service.login(request, source_ip) {
        Ok(session) => {
            let mut response = json_response(StatusCode::OK, &session.info);
            match session_cookie(&session.token, session.info.expires_at) {
                Ok(cookie) => {
                    response.headers_mut().append(SET_COOKIE, cookie);
                }
                Err(error) => return auth_error(error),
            }
            response
        }
        Err(error) => auth_error(error),
    }
}

async fn logout(State(service): State<Arc<AdminAuthService>>, headers: HeaderMap) -> Response {
    let Some(session_token) = cookie_value(&headers) else {
        return auth_error(Error::Unauthorized);
    };
    let Some(csrf_token) = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return auth_error(Error::InvalidCsrf);
    };
    match service.logout(&session_token, csrf_token) {
        Ok(()) => {
            let mut response = empty_response(StatusCode::NO_CONTENT);
            response.headers_mut().insert(
                SET_COOKIE,
                HeaderValue::from_static(
                    "bearnet_admin_session=; Secure; HttpOnly; SameSite=Strict; Path=/api/v1; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                ),
            );
            response
        }
        Err(error) => auth_error(error),
    }
}

async fn session(State(service): State<Arc<AdminAuthService>>, headers: HeaderMap) -> Response {
    let Some(session_token) = cookie_value(&headers) else {
        return auth_error(Error::Unauthorized);
    };
    match service.session(&session_token) {
        Ok(session) => json_response(StatusCode::OK, &session),
        Err(error) => auth_error(error),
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

fn auth_error(error: Error) -> Response {
    match error {
        Error::InvalidUsername => error_response(
            StatusCode::BAD_REQUEST,
            "administrator username must use 1 to 64 ASCII letters, digits, '.', '_' or '-'",
        ),
        Error::InvalidPassword => error_response(
            StatusCode::BAD_REQUEST,
            "new password must be 12 to 128 bytes and differ from the current password",
        ),
        Error::BootstrapUnavailable => {
            error_response(StatusCode::CONFLICT, "admin bootstrap is not available")
        }
        Error::BootstrapConfirmationFailed => {
            error_response(StatusCode::UNAUTHORIZED, "bootstrap confirmation failed")
        }
        Error::InvalidCredentials => {
            error_response(StatusCode::UNAUTHORIZED, "authentication failed")
        }
        Error::RateLimited => {
            let mut response = error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "too many authentication attempts",
            );
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from_static("900"));
            response
        }
        Error::Unauthorized => error_response(StatusCode::UNAUTHORIZED, "authentication required"),
        Error::InvalidCsrf => error_response(StatusCode::FORBIDDEN, "CSRF validation failed"),
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

pub(crate) fn error_response(status: StatusCode, message: &str) -> Response {
    json_response(status, &serde_json::json!({ "error": message }))
}

pub(crate) fn json_response(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => {
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = status;
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
        }
        Err(_) => {
            let mut response = Response::new(Body::from("{\"error\":\"internal error\"}"));
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
        }
    }
}

fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn session_cookie(
    session_token: &str,
    expires_at: chrono::DateTime<Utc>,
) -> Result<HeaderValue, Error> {
    let max_age = (expires_at - Utc::now()).num_seconds().max(0);
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={session_token}; Secure; HttpOnly; SameSite=Strict; Path=/api/v1; Max-Age={max_age}"
    ))
    .map_err(|_| Error::AuthenticationCryptography)
}

pub(crate) fn cookie_value(headers: &HeaderMap) -> Option<String> {
    let mut session = None;
    for header in headers.get_all(COOKIE) {
        let header = header.to_str().ok()?;
        for pair in header.split(';') {
            let (name, value) = pair.trim().split_once('=')?;
            if name == SESSION_COOKIE {
                if session.is_some() || value.is_empty() {
                    return None;
                }
                session = Some(value.to_owned());
            }
        }
    }
    session
}

pub(crate) async fn require_secure_transport(
    State(mode): State<AdminHttpMode>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer)
    else {
        return error_response(StatusCode::FORBIDDEN, "HTTPS required");
    };
    if !peer.ip().is_loopback() {
        return error_response(StatusCode::FORBIDDEN, "HTTPS required");
    }
    let source_ip = match mode {
        AdminHttpMode::LoopbackTest => peer.ip(),
        AdminHttpMode::ProxyHttps => {
            if single_header(request.headers(), "x-forwarded-proto") != Some("https") {
                return error_response(StatusCode::FORBIDDEN, "HTTPS required");
            }
            let Some(source_ip) = single_header(request.headers(), "x-bearnet-client-ip")
                .and_then(|value| value.parse().ok())
            else {
                return error_response(StatusCode::FORBIDDEN, "HTTPS required");
            };
            source_ip
        }
    };
    request.extensions_mut().insert(AuthSource(source_ip));
    next.run(request).await
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

pub(crate) async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.entry(CONTENT_SECURITY_POLICY).or_insert_with(|| {
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
    });
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}
