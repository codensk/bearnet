use super::{
    control_error, identity, json_ok, json_rejection, record_audit, AdminIdentity, AdminServices,
    EmptyBody,
};
use crate::audit::{AuditAction, AuditMetadata};
use axum::{
    extract::State,
    http::StatusCode,
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route("/api/v1/maintenance/status", get(status))
        .route("/api/v1/maintenance/check-update", get(check_update))
        .route("/api/v1/maintenance/apply-update", post(apply_update))
        .route("/api/v1/maintenance/rollback", post(rollback))
}

async fn status(State(services): State<AdminServices>) -> Response {
    match services.maintenance.status().await {
        Ok(status) => json_ok(StatusCode::OK, &status),
        Err(error) => control_error(error),
    }
}

async fn check_update(State(services): State<AdminServices>) -> Response {
    match services.maintenance.check_update().await {
        Ok(status) => json_ok(StatusCode::OK, &status),
        Err(error) => control_error(error),
    }
}

async fn apply_update(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    match services.maintenance.apply_update().await {
        Ok(status) => {
            record_audit(
                &services,
                AuditAction::MaintenanceApplyUpdate,
                None,
                AuditMetadata::None,
                &self::identity(identity),
            );
            json_ok(StatusCode::OK, &status)
        }
        Err(error) => control_error(error),
    }
}

async fn rollback(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    match services.maintenance.rollback().await {
        Ok(status) => {
            record_audit(
                &services,
                AuditAction::MaintenanceRollback,
                None,
                AuditMetadata::None,
                &self::identity(identity),
            );
            json_ok(StatusCode::OK, &status)
        }
        Err(error) => control_error(error),
    }
}
