use super::{control_error, json_rejection, AdminServices, EmptyBody};
use crate::Error;
use axum::{response::Response, routing::post, Json, Router};

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route("/api/v1/backup", post(backup))
        .route("/api/v1/backup/restore", post(restore))
}

async fn backup(
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    unavailable(payload)
}

async fn restore(
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    unavailable(payload)
}

fn unavailable(
    payload: std::result::Result<Json<EmptyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(rejection) = payload {
        return json_rejection(rejection);
    }
    control_error(Error::BackupUnavailable)
}
