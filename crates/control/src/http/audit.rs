use super::{control_error, json_ok, query_rejection, AdminServices};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Response,
    routing::get,
    Router,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    page: Option<u32>,
    page_size: Option<u32>,
}

pub(super) fn router() -> Router<AdminServices> {
    Router::new().route("/api/v1/audit", get(list))
}

async fn list(
    State(services): State<AdminServices>,
    query: std::result::Result<Query<AuditQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return query_rejection(),
    };
    match services
        .audit
        .list(query.page.unwrap_or(1), query.page_size.unwrap_or(20))
    {
        Ok(events) => json_ok(StatusCode::OK, &events),
        Err(error) => control_error(error),
    }
}
