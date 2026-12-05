pub mod audit;
pub mod auth;
pub mod backup;
pub mod maintenance;
pub mod metrics;
pub mod openapi;
pub mod profiles;
pub mod settings;
pub mod users;
mod web;

pub use auth::{router, router_with_mode, AdminHttpMode};

use crate::{
    AdminAuthService, AuditService, AuthorizationService, BackupService, ControlDb, Error,
    MaintenanceService, MetricsService, ProfileService, SettingsService,
};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Extension, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    Router,
};
use http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, Method, Request};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct AdminServices {
    pub db: Arc<ControlDb>,
    pub auth: Arc<AdminAuthService>,
    pub profiles: Arc<ProfileService>,
    pub settings: Arc<SettingsService>,
    pub audit: Arc<AuditService>,
    pub maintenance: Arc<MaintenanceService>,
    pub backup: Arc<BackupService>,
}

#[derive(Clone, Debug)]
pub(crate) struct AdminIdentity {
    pub username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyBody {}

pub fn admin_router(services: AdminServices) -> Router {
    admin_router_with_mode(services, AdminHttpMode::ProxyHttps)
}

pub fn admin_router_with_mode(services: AdminServices, mode: AdminHttpMode) -> Router {
    admin_router_inner(services, mode, true)
}

fn admin_router_for_assembly(services: AdminServices, mode: AdminHttpMode) -> Router {
    admin_router_inner(services, mode, false)
}

fn admin_router_inner(services: AdminServices, mode: AdminHttpMode, fallback: bool) -> Router {
    let router = Router::new()
        .merge(users::router())
        .merge(profiles::router())
        .merge(settings::router())
        .merge(audit::router())
        .merge(backup::router())
        .merge(maintenance::router())
        .merge(openapi::router())
        .with_state(services.clone());
    let router = if fallback {
        router.fallback(not_found)
    } else {
        router
    };
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(services, authorize))
        .layer(middleware::from_fn_with_state(
            mode,
            auth::require_secure_transport,
        ))
        .layer(middleware::from_fn(auth::security_headers))
}

pub fn production_router(
    services: AdminServices,
    metrics: Arc<MetricsService>,
    authorization: Arc<AuthorizationService>,
    service_token: String,
) -> Router {
    let auth = Arc::clone(&services.auth);
    Router::new()
        .merge(auth::router_for_assembly(
            Arc::clone(&auth),
            AdminHttpMode::ProxyHttps,
        ))
        .merge(metrics::router_for_assembly(
            metrics,
            auth,
            AdminHttpMode::ProxyHttps,
        ))
        .merge(admin_router_for_assembly(
            services,
            AdminHttpMode::ProxyHttps,
        ))
        .merge(crate::internal_api::router_for_assembly(
            authorization,
            service_token,
        ))
        .fallback(web::frontend)
        .layer(middleware::from_fn(auth::security_headers))
}

async fn authorize(
    State(state): State<AdminServices>,
    headers: HeaderMap,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if state.backup.restart_required() || state.settings.restart_required() {
        return control_error(Error::RestartRequired);
    }
    let Some(token) = auth::cookie_value(&headers) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Требуется аутентификация администратора",
        );
    };
    let read = matches!(*request.method(), Method::GET | Method::HEAD);
    let session = if read {
        state.auth.session(&token)
    } else {
        let Some(csrf) = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
        else {
            return api_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "Проверка CSRF не пройдена",
            );
        };
        state.auth.authenticate_csrf(&token, csrf)
    };
    let session = match session {
        Ok(session) => session,
        Err(Error::InvalidCsrf) => {
            return api_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "Проверка CSRF не пройдена",
            )
        }
        Err(_) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
                "Требуется аутентификация администратора",
            )
        }
    };
    if !read && !valid_content_type(&headers, request.uri().path()) {
        return api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Ожидается содержимое application/json",
        );
    }
    request.extensions_mut().insert(AdminIdentity {
        username: session.username,
    });
    next.run(request).await
}

fn valid_content_type(headers: &HeaderMap, path: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let expected_multipart = path == "/api/v1/backup/restore";
    value
        .to_str()
        .ok()
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            if expected_multipart {
                value.trim().eq_ignore_ascii_case("multipart/form-data")
            } else {
                value.trim().eq_ignore_ascii_case("application/json")
            }
        })
}

pub(crate) fn json_rejection(rejection: axum::extract::rejection::JsonRejection) -> Response {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Размер запроса превышает допустимый предел",
        )
    } else if rejection.status() == StatusCode::UNSUPPORTED_MEDIA_TYPE {
        api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Ожидается содержимое application/json",
        )
    } else {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Некорректное тело запроса",
        )
    }
}

pub(crate) fn query_rejection() -> Response {
    api_error(
        StatusCode::BAD_REQUEST,
        "invalid_query",
        "Некорректные параметры запроса",
    )
}

pub(crate) fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    auth::json_response(
        status,
        &serde_json::json!({"code": code, "message": message}),
    )
}

pub(crate) fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

pub(crate) fn control_error(error: Error) -> Response {
    let (status, code, message) = match error {
        Error::InvalidName => (
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "Имя пользователя должно содержать от 1 до 200 символов",
        ),
        Error::DuplicateName => (
            StatusCode::CONFLICT,
            "duplicate_name",
            "Пользователь с таким именем уже существует",
        ),
        Error::InvalidMaxSessions => (
            StatusCode::BAD_REQUEST,
            "invalid_max_sessions",
            "Лимит одновременных сессий должен быть не меньше одной",
        ),
        Error::IntegerOverflow { .. } => (
            StatusCode::BAD_REQUEST,
            "invalid_number",
            "Числовое значение вне допустимого диапазона",
        ),
        Error::UserNotFound => (
            StatusCode::NOT_FOUND,
            "user_not_found",
            "Пользователь не найден",
        ),
        Error::ProfileNotFound => (
            StatusCode::NOT_FOUND,
            "profile_not_found",
            "Профиль не найден",
        ),
        Error::ProfileRevoked => (
            StatusCode::CONFLICT,
            "profile_revoked",
            "Профиль уже отозван",
        ),
        Error::AddressPoolExhausted => (
            StatusCode::CONFLICT,
            "address_pool_exhausted",
            "Пул туннельных адресов исчерпан",
        ),
        Error::InvalidProfileConfig(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_profile_config",
            "Конфигурация профиля некорректна",
        ),
        Error::InvalidControlRequest => (
            StatusCode::BAD_REQUEST,
            "invalid_id",
            "Некорректный идентификатор ресурса",
        ),
        Error::InvalidPagination => (
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "Номер страницы и размер страницы должны быть в диапазоне 1–100",
        ),
        Error::InvalidSettingsField(field) => return invalid_settings(field),
        Error::PortOccupied(_) => (
            StatusCode::CONFLICT,
            "port_occupied",
            "Указанный порт уже занят или конфликтует с другим сервисом",
        ),
        Error::SettingsConflict => (
            StatusCode::CONFLICT,
            "settings_conflict",
            "Настройки были изменены другим запросом; повторите операцию",
        ),
        Error::SettingsRecoveryRequired => (
            StatusCode::SERVICE_UNAVAILABLE,
            "settings_recovery_required",
            "Откат настроек не завершён; требуется восстановление перед продолжением",
        ),
        Error::MaintenanceRecoveryRequired => (
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance_recovery_required",
            "Результат операции обслуживания не подтверждён; требуется восстановление",
        ),
        Error::MaintenanceUnsupportedPlatform => (
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance_unsupported_platform",
            "Операции обслуживания поддерживаются только на Linux",
        ),
        Error::MaintenanceNotReceived => (
            StatusCode::CONFLICT,
            "maintenance_not_received",
            "Операция не была получена помощником; поздний запрос заблокирован",
        ),
        Error::MaintenanceOperationUnknown => (
            StatusCode::NOT_FOUND,
            "maintenance_operation_unknown",
            "Неизвестная или уже разрешённая операция обслуживания",
        ),
        Error::MaintenanceOperationAmbiguous => (
            StatusCode::CONFLICT,
            "maintenance_operation_ambiguous",
            "Укажите UUID операции обслуживания для восстановления",
        ),
        Error::MaintenanceUnavailable
        | Error::MaintenancePermission
        | Error::MaintenanceProtocol
        | Error::MaintenanceUncertain
        | Error::MaintenanceTimeout => (
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance_unavailable",
            "Операция обслуживания не выполнена или служба недоступна",
        ),
        Error::BackupAuthentication => (
            StatusCode::BAD_REQUEST,
            "backup_authentication_failed",
            "Неверная парольная фраза или повреждённый архив; активные данные не заменялись",
        ),
        Error::BackupValidation => (
            StatusCode::BAD_REQUEST,
            "backup_invalid",
            "Архив, база данных или конфигурация не прошли проверку; активные данные не заменялись",
        ),
        Error::BackupTooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Размер архива превышает допустимый предел",
        ),
        Error::BackupInvalidRequest => (
            StatusCode::BAD_REQUEST,
            "invalid_backup_request",
            "Укажите пароль, свежий TOTP, отдельную парольную фразу и корректный архив",
        ),
        Error::BackupRecoveryRequired => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_recovery_required",
            "Восстановление прервано; не используйте узел до завершения восстановления журнала при запуске",
        ),
        Error::RestartRequired => (
            StatusCode::SERVICE_UNAVAILABLE,
            "restart_required",
            "Изменения сохранены; требуется полный перезапуск узла и новый вход",
        ),
        Error::BackupEncryption | Error::BackupIo(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_failed",
            "Операция резервного копирования не выполнена; секретные данные не сохранены",
        ),
        Error::InvalidCredentials => (
            StatusCode::UNAUTHORIZED,
            "invalid_reauthentication",
            "Повторная проверка пароля и свежего TOTP не пройдена; получите новый код",
        ),
        Error::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Требуется аутентификация администратора",
        ),
        Error::InvalidCsrf => (
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "Проверка CSRF не пройдена",
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Внутренняя ошибка; изменения могут быть не применены",
        ),
    };
    api_error(status, code, message)
}

fn invalid_settings(field: &'static str) -> Response {
    let code = match field {
        "admin_port" => "invalid_admin_port",
        "decoy_url" => "invalid_decoy_url",
        "retention_days" => "invalid_retention",
        "dns_servers" => "invalid_dns",
        "mtu" => "invalid_mtu",
        "relay_listen" | "gateway_listen" | "gateway_upstream" => "invalid_transport",
        _ => "invalid_settings",
    };
    api_error(
        StatusCode::BAD_REQUEST,
        code,
        "Настройки содержат некорректные или несогласованные значения",
    )
}

async fn not_found() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "not_found",
        "Запрошенный ресурс не найден",
    )
}

pub(crate) fn json_ok<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let mut response = auth::json_response(status, value);
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) fn identity(extension: Option<Extension<AdminIdentity>>) -> AdminIdentity {
    extension
        .expect("admin authorization middleware inserts identity")
        .0
}
