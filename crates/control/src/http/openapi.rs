use super::{json_ok, AdminServices};
use axum::{http::StatusCode, response::Response, routing::get, Router};
use serde_json::{json, Value};

pub(super) fn router() -> Router<AdminServices> {
    Router::new().route("/api/v1/openapi.json", get(document))
}

async fn document() -> Response {
    json_ok(StatusCode::OK, &openapi())
}

fn openapi() -> Value {
    let cookie = json!([{"cookieAuth": []}]);
    let mutation = json!([{"cookieAuth": [], "csrfToken": []}]);
    let mut paths = serde_json::Map::new();
    for (path, methods) in [
        ("/api/v1/users", &[("get", false), ("post", true)][..]),
        (
            "/api/v1/users/{id}",
            &[("get", false), ("put", true), ("delete", true)][..],
        ),
        ("/api/v1/users/{id}/disable", &[("post", true)][..]),
        ("/api/v1/users/{id}/reset-quota", &[("post", true)][..]),
        ("/api/v1/profiles", &[("get", false), ("post", true)][..]),
        (
            "/api/v1/profiles/{id}",
            &[("get", false), ("delete", true)][..],
        ),
        ("/api/v1/profiles/{id}/reissue", &[("post", true)][..]),
        ("/api/v1/profiles/{id}/download", &[("get", false)][..]),
        ("/api/v1/settings", &[("get", false), ("put", true)][..]),
        ("/api/v1/audit", &[("get", false)][..]),
        ("/api/v1/backup", &[("post", true)][..]),
        ("/api/v1/backup/restore", &[("post", true)][..]),
        ("/api/v1/maintenance/status", &[("get", false)][..]),
        ("/api/v1/maintenance/check-update", &[("get", false)][..]),
        ("/api/v1/maintenance/apply-update", &[("post", true)][..]),
        ("/api/v1/maintenance/rollback", &[("post", true)][..]),
        ("/api/v1/metrics/summary", &[("get", false)][..]),
        ("/api/v1/metrics/timeseries", &[("get", false)][..]),
        ("/api/v1/sessions", &[("get", false)][..]),
        ("/api/v1/auth/session", &[("get", false)][..]),
        ("/api/v1/auth/logout", &[("post", true)][..]),
    ] {
        let mut operations = serde_json::Map::new();
        for (method, is_mutation) in methods {
            let mut operation = json!({
                "responses": {
                    "200": {"description": "Успешный ответ"},
                    "401": {"description": "Требуется административная сессия", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ApiError"}}}},
                    "403": {"description": "CSRF или HTTPS не прошёл проверку"}
                },
                "security": if *is_mutation { mutation.clone() } else { cookie.clone() },
            });
            if path.contains("{id}") {
                operation["parameters"] = json!([{"name":"id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}]);
            }
            if *is_mutation {
                operation["requestBody"] = json!({"required": path != "/api/v1/auth/logout" && !(*method == "delete"), "content": {"application/json": {}}});
            }
            match (path, *method) {
                ("/api/v1/auth/session", _) | ("/api/v1/auth/logout", _) => {
                    operation["responses"]["401"]["content"]["application/json"]["schema"]
                        ["$ref"] = Value::String("#/components/schemas/LegacyAuthError".to_owned());
                }
                ("/api/v1/profiles/{id}/download", _) => {
                    operation["responses"]["410"] = json!({"description":"Секрет был доступен только в исходном create/reissue ответе","content":{"application/json":{"schema":{"$ref":"#/components/schemas/ApiError"},"example":{"code":"profile_secret_unavailable","message":"Секрет профиля выдаётся только один раз при создании или перевыпуске"}}}});
                }
                ("/api/v1/backup", _) | ("/api/v1/backup/restore", _) => {
                    operation["responses"]["501"] = json!({"description":"Age backup/restore ещё не реализован","content":{"application/json":{"schema":{"$ref":"#/components/schemas/ApiError"},"example":{"code":"backup_unavailable","message":"Резервное копирование недоступно"}}}});
                }
                (path, _) if path.starts_with("/api/v1/maintenance/") => {
                    operation["responses"]["503"] = json!({"description":"Root-only helper недоступен; операция не выполнена","content":{"application/json":{"schema":{"$ref":"#/components/schemas/ApiError"}}}});
                }
                ("/api/v1/settings", "put") => {
                    operation["requestBody"]["content"]["application/json"]["example"] = json!({"expected_revision":1,"settings":{"admin_port":9443,"mtu":1420,"retention_days":30}});
                    operation["responses"]["409"] =
                        json!({"description":"Занятый порт или устаревший expected_revision"});
                    operation["responses"]["503"] = json!({"description":"Typed helper недоступен; активная revision сохранена"});
                }
                _ => {}
            }
            operations.insert((*method).to_owned(), operation);
        }
        paths.insert(path.to_owned(), Value::Object(operations));
    }
    paths.insert(
        "/api/v1/auth/login".to_owned(),
        json!({"post": {"security": [], "requestBody": {"required": true, "content": {"application/json": {"example": {"username":"admin","password":"<password>","totp":"123456"}}}}, "responses": {"200": {"description":"Сессия создана; Secure HttpOnly cookie установлен"}, "401": {"description":"Общая ошибка аутентификации", "content":{"application/json":{"schema":{"$ref":"#/components/schemas/LegacyAuthError"}}}}}}}),
    );
    paths.insert(
        "/api/v1/auth/bootstrap/begin".to_owned(),
        json!({"post": {"security": [], "responses": {"201":{"description":"Одноразовые bootstrap-данные выданы"},"409":{"description":"Bootstrap недоступен"}}}}),
    );
    paths.insert(
        "/api/v1/auth/bootstrap/confirm".to_owned(),
        json!({"post": {"security": [], "responses": {"204":{"description":"Пароль изменён и TOTP подтверждён"},"401":{"description":"Подтверждение не выполнено"}}}}),
    );
    for path in [
        "/internal/v1/sessions/open",
        "/internal/v1/sessions/{id}/heartbeat",
        "/internal/v1/sessions/{id}/close",
        "/internal/v1/metrics/events",
    ] {
        paths.insert(path.to_owned(), json!({"post": {"x-loopback-only": true, "security": [{"serviceToken": []}], "responses": {"401":{"description":"Требуется loopback peer и отдельный service bearer token"}}}}));
    }
    json!({
        "openapi": "3.0.3",
        "info": {"title": "BearNet Control Plane", "version": "1"},
        "paths": paths,
        "components": {
            "securitySchemes": {
                "cookieAuth": {"type":"apiKey","in":"cookie","name":"bearnet_admin_session"},
                "csrfToken": {"type":"apiKey","in":"header","name":"X-CSRF-Token"},
                "serviceToken": {"type":"http","scheme":"bearer"}
            },
            "schemas": {
                "ApiError": {"type":"object","required":["code","message"],"properties":{"code":{"type":"string"},"message":{"type":"string"}},"example":{"code":"invalid_csrf","message":"Проверка CSRF не пройдена"}},
                "LegacyAuthError": {"type":"object","required":["error"],"properties":{"error":{"type":"string"}},"example":{"error":"authentication failed"}},
                "OneTimeProfileDownload": {"type":"object","required":["filename","contents"],"properties":{"filename":{"type":"string","example":"00000000-0000-0000-0000-000000000000.bearnet"},"contents":{"type":"string","description":"Flat .bearnet v1 JSON; returned only by create/reissue, never persisted or available to later GETs"}}},
                "AuditEvent": {"type":"object","properties":{"actor":{"type":"string"},"action":{"type":"string"},"entity_id":{"type":"string","nullable":true,"format":"uuid"},"metadata":{"type":"object","description":"Allowlisted revision or changed-field names only; no bodies, secrets, cookies or source IP"}}}
            }
        }
    })
}
