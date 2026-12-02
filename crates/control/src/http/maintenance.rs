use super::{
    control_error, identity, json_ok, json_rejection, AdminIdentity, AdminServices, EmptyBody,
};
use crate::audit::{MaintenanceJournal, MaintenanceOperationKind};
use crate::{Error, MaintenanceStatus};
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
    let journal = MaintenanceJournal::new(services.db.clone());
    match journal.has_unresolved() {
        Ok(true) => control_error(Error::MaintenanceRecoveryRequired),
        Ok(false) => match services.maintenance.status().await {
            Ok(status) => json_ok(StatusCode::OK, &status),
            Err(error) => control_error(error),
        },
        Err(error) => control_error(error),
    }
}

async fn check_update(State(services): State<AdminServices>) -> Response {
    let journal = MaintenanceJournal::new(services.db.clone());
    match journal.has_unresolved() {
        Ok(true) => control_error(Error::MaintenanceRecoveryRequired),
        Ok(false) => match services.maintenance.check_update().await {
            Ok(status) => json_ok(StatusCode::OK, &status),
            Err(error) => control_error(error),
        },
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
    run_operation(
        services,
        self::identity(identity).username,
        MaintenanceOperationKind::ApplyUpdate,
    )
    .await
}

async fn rollback(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    run_operation(
        services,
        self::identity(identity).username,
        MaintenanceOperationKind::Rollback,
    )
    .await
}

async fn run_operation(
    services: AdminServices,
    actor: String,
    operation: MaintenanceOperationKind,
) -> Response {
    let journal = MaintenanceJournal::new(services.db.clone());
    let id = match journal.begin(&actor, operation) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    let result = match operation {
        MaintenanceOperationKind::ApplyUpdate => services.maintenance.apply_update().await,
        MaintenanceOperationKind::Rollback => services.maintenance.rollback().await,
    };
    if journal
        .finish(id, operation, result.is_ok(), &actor)
        .is_err()
    {
        return control_error(Error::MaintenanceRecoveryRequired);
    }
    match result {
        Ok(status) => maintenance_success(status),
        Err(error) => control_error(error),
    }
}

fn maintenance_success(status: MaintenanceStatus) -> Response {
    json_ok(StatusCode::OK, &status)
}
