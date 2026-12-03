use super::{control_error, identity, json_ok, json_rejection, AdminIdentity, AdminServices};
use crate::backup::MAX_ARCHIVE_BYTES;
use crate::{AdminReauth, AgeEncryptedArchive, Error, Result};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, State},
    http::{header, HeaderValue, StatusCode},
    response::Response,
    routing::post,
    Extension, Json, Router,
};
use chrono::{SecondsFormat, Utc};
use serde::Deserialize;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_EXPORT_BODY_BYTES: usize = 2048;
pub(super) const MAX_MULTIPART_BODY_BYTES: usize = MAX_ARCHIVE_BYTES + 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRequest {
    password: String,
    totp: String,
    passphrase: String,
}

impl Drop for ExportRequest {
    fn drop(&mut self) {
        self.password.zeroize();
        self.totp.zeroize();
        self.passphrase.zeroize();
    }
}

#[derive(Default)]
struct RestoreFields {
    password: String,
    totp: String,
    passphrase: String,
    archive: Option<Vec<u8>>,
}

impl Drop for RestoreFields {
    fn drop(&mut self) {
        self.password.zeroize();
        self.totp.zeroize();
        self.passphrase.zeroize();
    }
}

pub(super) fn router() -> Router<AdminServices> {
    Router::new()
        .route(
            "/api/v1/backup",
            post(backup).layer(DefaultBodyLimit::max(MAX_EXPORT_BODY_BYTES)),
        )
        .route(
            "/api/v1/backup/restore",
            post(restore).layer(DefaultBodyLimit::max(MAX_MULTIPART_BODY_BYTES)),
        )
}

async fn backup(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Json<ExportRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(request) => request,
        Err(rejection) => return json_rejection(rejection),
    };
    let actor = self::identity(identity).username;
    let service = Arc::clone(&services.backup);
    let result = tokio::task::spawn_blocking(move || {
        let reauth = AdminReauth::new(actor, request.password.clone(), request.totp.clone());
        service.export(reauth, &request.passphrase)
    })
    .await;
    match result {
        Ok(Ok(archive)) => archive_response(archive),
        Ok(Err(error)) => control_error(error),
        Err(_) => control_error(Error::BackupEncryption),
    }
}

async fn restore(
    State(services): State<AdminServices>,
    identity: Option<Extension<AdminIdentity>>,
    payload: std::result::Result<Multipart, axum::extract::multipart::MultipartRejection>,
) -> Response {
    let mut multipart = match payload {
        Ok(multipart) => multipart,
        Err(_) => return control_error(Error::BackupInvalidRequest),
    };
    let fields = match read_fields(&mut multipart).await {
        Ok(fields) => fields,
        Err(error) => return control_error(error),
    };
    let actor = self::identity(identity).username;
    let service = Arc::clone(&services.backup);
    let result = tokio::task::spawn_blocking(move || {
        let mut fields = fields;
        let archive =
            AgeEncryptedArchive::new(fields.archive.take().ok_or(Error::BackupInvalidRequest)?)?;
        let reauth = AdminReauth::new(actor, fields.password.clone(), fields.totp.clone());
        service.restore(archive, reauth, &fields.passphrase)
    })
    .await;
    match result {
        Ok(Ok(report)) => json_ok(StatusCode::OK, &report),
        Ok(Err(error)) => control_error(error),
        Err(_) => control_error(Error::BackupRecoveryRequired),
    }
}

async fn read_fields(multipart: &mut Multipart) -> Result<RestoreFields> {
    let mut fields = RestoreFields::default();
    let mut seen = [false; 4];
    while let Some(mut field) = multipart.next_field().await.map_err(multipart_error)? {
        let name = field.name().ok_or(Error::BackupInvalidRequest)?.to_owned();
        let index = match name.as_str() {
            "password" => 0,
            "totp" => 1,
            "passphrase" => 2,
            "archive" => 3,
            _ => return Err(Error::BackupInvalidRequest),
        };
        if seen[index] {
            return Err(Error::BackupInvalidRequest);
        }
        seen[index] = true;
        if index == 3 {
            let mut bytes = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
                if bytes.len().saturating_add(chunk.len()) > MAX_ARCHIVE_BYTES {
                    return Err(Error::BackupTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            fields.archive = Some(bytes);
        } else {
            let maximum = match index {
                0 => 128,
                1 => 6,
                2 => 1024,
                _ => unreachable!(),
            };
            let mut bytes = Zeroizing::new(Vec::new());
            while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
                if bytes.len().saturating_add(chunk.len()) > maximum {
                    return Err(Error::BackupInvalidRequest);
                }
                bytes.extend_from_slice(&chunk);
            }
            let value = String::from_utf8(bytes.as_slice().to_vec())
                .map_err(|_| Error::BackupInvalidRequest)?;
            match index {
                0 => fields.password = value,
                1 => fields.totp = value,
                2 => fields.passphrase = value,
                _ => unreachable!(),
            }
        }
    }
    if seen.iter().any(|seen| !seen) {
        return Err(Error::BackupInvalidRequest);
    }
    Ok(fields)
}

fn multipart_error(error: axum::extract::multipart::MultipartError) -> Error {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        Error::BackupTooLarge
    } else {
        Error::BackupInvalidRequest
    }
}

fn archive_response(archive: AgeEncryptedArchive) -> Response {
    let bytes = archive.into_bytes();
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let safe_timestamp = timestamp.replace([':', '-'], "");
    let filename = format!("bearnet-node-{safe_timestamp}.age");
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/age"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .expect("generated backup filename is a valid header"),
    );
    response
}
