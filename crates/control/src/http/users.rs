use super::{
    control_error, empty_response, identity, json_ok, json_rejection, query_rejection,
    record_audit, AdminIdentity, AdminServices, EmptyBody,
};
use crate::audit::{AuditAction, AuditMetadata};
use crate::{Error, NewUser, User, UserId};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserRequest {
    name: String,
    expires_at: Option<DateTime<Utc>>,
    quota_bytes: Option<u64>,
    max_sessions: u32,
}

impl From<UserRequest> for NewUser {
    fn from(request: UserRequest) -> Self {
        Self {
            name: request.name,
            expires_at: request.expires_at,
            quota_bytes: request.quota_bytes,
            max_sessions: request.max_sessions,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    search: Option<String>,
    page: Option<u32>,
    page_size: Option<u32>,
}

#[derive(Serialize)]
struct UserResponse {
    id: Uuid,
    name: String,
    enabled: bool,
    expires_at: Option<DateTime<Utc>>,
    quota_bytes: Option<u64>,
    used_bytes: u64,
    max_sessions: u32,
    created_at: DateTime<Utc>,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id.0,
            name: user.name,
            enabled: user.enabled,
            expires_at: user.expires_at,
            quota_bytes: user.quota_bytes,
            used_bytes: user.used_bytes,
            max_sessions: user.max_sessions,
            created_at: user.created_at,
        }
    }
}

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route("/api/v1/users", get(list).post(create))
        .route(
            "/api/v1/users/{id}",
            get(get_user).put(update).delete(remove),
        )
        .route("/api/v1/users/{id}/disable", post(disable))
        .route("/api/v1/users/{id}/reset-quota", post(reset_quota))
}

async fn create(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<UserRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match services.profiles.create_user(request.into()) {
        Ok(user) => {
            let identity = self::identity(identity);
            record_audit(
                &services,
                AuditAction::UserCreate,
                Some(user.id.0),
                AuditMetadata::None,
                &identity,
            );
            json_ok(StatusCode::CREATED, &UserResponse::from(user))
        }
        Err(error) => control_error(error),
    }
}

async fn list(
    State(services): State<AdminServices>,
    query: std::result::Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return query_rejection(),
    };
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(20);
    match services
        .db
        .list_users_page(query.search.as_deref(), page, page_size)
    {
        Ok(result) => json_ok(
            StatusCode::OK,
            &serde_json::json!({
                "users": result.users.into_iter().map(UserResponse::from).collect::<Vec<_>>(),
                "total": result.total,
                "page": page,
                "page_size": page_size,
            }),
        ),
        Err(error) => control_error(error),
    }
}

async fn get_user(State(services): State<AdminServices>, Path(id): Path<String>) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    match services.db.user(id) {
        Ok(user) => json_ok(StatusCode::OK, &UserResponse::from(user)),
        Err(error) => control_error(error),
    }
}

async fn update(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    Path(id): Path<String>,
    payload: std::result::Result<Json<UserRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match services.profiles.update_user(id, request.into()) {
        Ok(user) => {
            record_audit(
                &services,
                AuditAction::UserUpdate,
                Some(id.0),
                AuditMetadata::ChangedFields(&[
                    "name",
                    "expires_at",
                    "quota_bytes",
                    "max_sessions",
                ]),
                &self::identity(identity),
            );
            json_ok(StatusCode::OK, &UserResponse::from(user))
        }
        Err(error) => control_error(error),
    }
}

async fn disable(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    Path(id): Path<String>,
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    match services.profiles.disable_user(id) {
        Ok(()) => {
            record_audit(
                &services,
                AuditAction::UserDisable,
                Some(id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            empty_response(StatusCode::NO_CONTENT)
        }
        Err(error) => control_error(error),
    }
}

async fn reset_quota(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    Path(id): Path<String>,
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    match services.profiles.reset_user_quota(id) {
        Ok(()) => {
            record_audit(
                &services,
                AuditAction::UserResetQuota,
                Some(id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            empty_response(StatusCode::NO_CONTENT)
        }
        Err(error) => control_error(error),
    }
}

async fn remove(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    Path(id): Path<String>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    match services.profiles.delete_user(id) {
        Ok(()) => {
            record_audit(
                &services,
                AuditAction::UserDelete,
                Some(id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            empty_response(StatusCode::NO_CONTENT)
        }
        Err(error) => control_error(error),
    }
}

fn parse_id(id: &str) -> crate::Result<UserId> {
    Uuid::parse_str(id)
        .map(UserId)
        .map_err(|_| Error::InvalidControlRequest)
}
