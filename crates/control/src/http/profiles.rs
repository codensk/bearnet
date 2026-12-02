use super::{
    api_error, control_error, empty_response, identity, json_ok, json_rejection, query_rejection,
    record_audit, AdminIdentity, AdminServices, EmptyBody,
};
use crate::audit::{AuditAction, AuditMetadata};
use crate::{Error, Profile, UserId};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use bearnet_protocol::ProfileId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    user_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    user_id: Option<Uuid>,
    page: Option<u32>,
    page_size: Option<u32>,
}

#[derive(Serialize)]
struct ProfileResponse {
    id: Uuid,
    user_id: Uuid,
    public_key: String,
    tunnel_ips: Vec<IpAddr>,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

impl From<Profile> for ProfileResponse {
    fn from(profile: Profile) -> Self {
        Self {
            id: profile.id.0,
            user_id: profile.user_id.0,
            public_key: hex::encode(profile.public_key.as_bytes()),
            tunnel_ips: profile.tunnel_ips,
            created_at: profile.created_at,
            revoked_at: profile.revoked_at,
        }
    }
}

#[derive(Serialize)]
struct DownloadResponse<'a> {
    filename: &'a str,
    contents: &'a str,
}

#[derive(Serialize)]
struct IssuedResponse<'a> {
    profile: ProfileResponse,
    download: DownloadResponse<'a>,
}

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route("/api/v1/profiles", get(list).post(create))
        .route("/api/v1/profiles/{id}", get(get_profile).delete(revoke))
        .route("/api/v1/profiles/{id}/reissue", post(reissue))
        .route("/api/v1/profiles/{id}/download", get(download_unavailable))
}

async fn create(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<CreateRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    match services.profiles.create(UserId(request.user_id)) {
        Ok(issued) => {
            record_audit(
                &services,
                AuditAction::ProfileCreate,
                Some(issued.profile.id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            json_ok(
                StatusCode::CREATED,
                &IssuedResponse {
                    profile: ProfileResponse::from(issued.profile.clone()),
                    download: DownloadResponse {
                        filename: &issued.download.filename,
                        contents: issued.download.contents.as_str(),
                    },
                },
            )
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
        .profiles
        .list_page(query.user_id.map(UserId), page, page_size)
    {
        Ok(result) => json_ok(
            StatusCode::OK,
            &serde_json::json!({
                "profiles": result.profiles.into_iter().map(ProfileResponse::from).collect::<Vec<_>>(),
                "total": result.total,
                "page": page,
                "page_size": page_size,
            }),
        ),
        Err(error) => control_error(error),
    }
}

async fn get_profile(State(services): State<AdminServices>, Path(id): Path<String>) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    match services.profiles.get(id) {
        Ok(profile) => json_ok(StatusCode::OK, &ProfileResponse::from(profile)),
        Err(error) => control_error(error),
    }
}

async fn reissue(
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
    match services.profiles.reissue(id) {
        Ok(issued) => {
            record_audit(
                &services,
                AuditAction::ProfileReissue,
                Some(id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            json_ok(
                StatusCode::OK,
                &IssuedResponse {
                    profile: ProfileResponse::from(issued.profile.clone()),
                    download: DownloadResponse {
                        filename: &issued.download.filename,
                        contents: issued.download.contents.as_str(),
                    },
                },
            )
        }
        Err(error) => control_error(error),
    }
}

async fn revoke(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    Path(id): Path<String>,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(error) => return control_error(error),
    };
    match services.profiles.revoke(id) {
        Ok(_) => {
            record_audit(
                &services,
                AuditAction::ProfileRevoke,
                Some(id.0),
                AuditMetadata::None,
                &self::identity(identity),
            );
            empty_response(StatusCode::NO_CONTENT)
        }
        Err(error) => control_error(error),
    }
}

async fn download_unavailable(Path(id): Path<String>) -> Response {
    let _ = parse_id(&id);
    api_error(
        StatusCode::GONE,
        "profile_secret_unavailable",
        "Секрет профиля выдаётся только один раз при создании или перевыпуске",
    )
}

fn parse_id(id: &str) -> crate::Result<ProfileId> {
    Uuid::parse_str(id)
        .map(ProfileId)
        .map_err(|_| Error::InvalidControlRequest)
}
