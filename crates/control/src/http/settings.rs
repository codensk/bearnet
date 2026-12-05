use super::{control_error, identity, json_ok, json_rejection, AdminIdentity, AdminServices};
use crate::{Error, SettingsInput};
use axum::{
    extract::State, http::StatusCode, response::Response, routing::get, Extension, Json, Router,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    expected_revision: u64,
    settings: SettingsInput,
}

pub(super) fn router() -> Router<AdminServices> {
    Router::new().route("/api/v1/settings", get(current).put(apply))
}

async fn current(State(services): State<AdminServices>) -> Response {
    match services.settings.current() {
        Ok(settings) => json_ok(StatusCode::OK, &settings),
        Err(error) => control_error(error),
    }
}

async fn apply(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<ApplyRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    let settings = std::sync::Arc::clone(&services.settings);
    let actor = self::identity(identity).username;
    let result = tokio::task::spawn_blocking(move || {
        settings.apply_at(&actor, request.expected_revision, request.settings)
    })
    .await;
    match result {
        Ok(Ok(settings)) => json_ok(StatusCode::OK, &settings),
        Ok(Err(error)) => control_error(error),
        Err(_) => control_error(Error::MaintenanceUnavailable),
    }
}
