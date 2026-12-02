use super::{
    control_error, identity, json_ok, json_rejection, AdminIdentity, AdminServices, EmptyBody,
};
use crate::audit::{MaintenanceJournal, MaintenanceRecoveryMetadata};
use crate::maintenance::definite_pre_dispatch;
use crate::{
    Error, MaintenanceOperationKind, MaintenanceReceiptOutcome, MaintenanceState, MaintenanceStatus,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route("/api/v1/maintenance/status", get(status))
        .route("/api/v1/maintenance/check-update", get(check_update))
        .route("/api/v1/maintenance/apply-update", post(apply_update))
        .route("/api/v1/maintenance/rollback", post(rollback))
        .route("/api/v1/maintenance/reconcile", post(reconcile))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconcileRequest {
    operation_id: Option<Uuid>,
}

#[derive(Serialize)]
struct MaintenanceRecovery {
    required: bool,
    operations: Vec<MaintenanceRecoveryMetadata>,
}

#[derive(Serialize)]
struct MaintenanceApiResponse {
    #[serde(flatten)]
    status: MaintenanceStatus,
    recovery: MaintenanceRecovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiptDecision {
    Completed,
    Failed,
    NotReceived,
    Unknown,
}

async fn status(State(services): State<AdminServices>) -> Response {
    match services.maintenance.status().await {
        Ok(status) => maintenance_api_response(status, &services.db),
        Err(error) => control_error(error),
    }
}

async fn check_update(State(services): State<AdminServices>) -> Response {
    match services.maintenance.check_update().await {
        Ok(status) => maintenance_api_response(status, &services.db),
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

async fn reconcile(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<ReconcileRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    let actor = self::identity(identity).username;
    let journal = MaintenanceJournal::new(services.db.clone());
    let target = match journal.reconciliation_target(request.operation_id) {
        Ok(target) => target,
        Err(error) => return control_error(error),
    };
    let status = match services
        .maintenance
        .status_for(target.id, target.operation)
        .await
    {
        Ok(status) => status,
        Err(_) => return control_error(Error::MaintenanceRecoveryRequired),
    };
    match receipt_decision(&status, target.id, target.operation) {
        ReceiptDecision::NotReceived => {
            if journal
                .not_received(target.id, target.operation, &actor)
                .is_err()
            {
                return control_error(Error::MaintenanceRecoveryRequired);
            }
            maintenance_api_response(status, &services.db)
        }
        ReceiptDecision::Completed | ReceiptDecision::Failed => {
            let succeeded = receipt_decision(&status, target.id, target.operation)
                == ReceiptDecision::Completed;
            if journal
                .reconcile(target.id, target.operation, succeeded, &actor)
                .is_err()
            {
                return control_error(Error::MaintenanceRecoveryRequired);
            }
            maintenance_api_response(status, &services.db)
        }
        ReceiptDecision::Unknown => control_error(Error::MaintenanceRecoveryRequired),
    }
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
        MaintenanceOperationKind::ApplyUpdate => services.maintenance.apply_update(id).await,
        MaintenanceOperationKind::Rollback => services.maintenance.rollback(id).await,
    };
    match result {
        Ok(status) => match receipt_decision(&status, id, operation) {
            ReceiptDecision::Completed => {
                if journal.finish(id, operation, true, &actor).is_err() {
                    return control_error(Error::MaintenanceRecoveryRequired);
                }
                maintenance_api_response(status, &services.db)
            }
            ReceiptDecision::NotReceived => {
                if journal.not_received(id, operation, &actor).is_err() {
                    return control_error(Error::MaintenanceRecoveryRequired);
                }
                control_error(Error::MaintenanceNotReceived)
            }
            ReceiptDecision::Failed => {
                if journal.finish(id, operation, false, &actor).is_err() {
                    return control_error(Error::MaintenanceRecoveryRequired);
                }
                control_error(Error::MaintenanceUnavailable)
            }
            ReceiptDecision::Unknown => uncertain_outcome(&journal, id, operation, &actor),
        },
        Err(error) if definite_pre_dispatch(&error) => {
            if journal.finish(id, operation, false, &actor).is_err() {
                return control_error(Error::MaintenanceRecoveryRequired);
            }
            control_error(error)
        }
        Err(_) => uncertain_outcome(&journal, id, operation, &actor),
    }
}

fn uncertain_outcome(
    journal: &MaintenanceJournal,
    id: Uuid,
    operation: MaintenanceOperationKind,
    actor: &str,
) -> Response {
    let _ = journal.mark_uncertain(id, operation, actor);
    control_error(Error::MaintenanceRecoveryRequired)
}

fn receipt_decision(
    status: &MaintenanceStatus,
    id: Uuid,
    operation: MaintenanceOperationKind,
) -> ReceiptDecision {
    let Some(receipt) = &status.receipt else {
        return ReceiptDecision::Unknown;
    };
    if receipt.operation_id != id || receipt.operation != operation {
        return ReceiptDecision::Unknown;
    }
    match (status.state, receipt.outcome) {
        (MaintenanceState::Failed, MaintenanceReceiptOutcome::Completed) => {
            ReceiptDecision::Unknown
        }
        (_, MaintenanceReceiptOutcome::Completed) => ReceiptDecision::Completed,
        (_, MaintenanceReceiptOutcome::Failed) => ReceiptDecision::Failed,
        (_, MaintenanceReceiptOutcome::NotReceived) => ReceiptDecision::NotReceived,
        (_, MaintenanceReceiptOutcome::Accepted) => ReceiptDecision::Unknown,
    }
}

fn maintenance_api_response(
    status: MaintenanceStatus,
    db: &std::sync::Arc<crate::ControlDb>,
) -> Response {
    let journal = MaintenanceJournal::new(db.clone());
    let operations = match journal.unresolved() {
        Ok(operations) => operations,
        Err(error) => return control_error(error),
    };
    json_ok(
        StatusCode::OK,
        &MaintenanceApiResponse {
            status,
            recovery: MaintenanceRecovery {
                required: !operations.is_empty(),
                operations,
            },
        },
    )
}
