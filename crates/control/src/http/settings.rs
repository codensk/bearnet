use super::{control_error, identity, json_ok, json_rejection, AdminIdentity, AdminServices};
use crate::SettingsInput;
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
    match services.settings.apply_at(
        &self::identity(identity).username,
        request.expected_revision,
        request.settings,
    ) {
        Ok(settings) => json_ok(StatusCode::OK, &settings),
        Err(error) => control_error(error),
    }
}
