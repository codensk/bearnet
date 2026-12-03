use super::backup::{MAX_EXPORT_BODY_BYTES, MAX_MULTIPART_BODY_BYTES};
use super::{json_ok, AdminServices};
use crate::backup::MAX_ARCHIVE_BYTES;
use axum::{http::StatusCode, response::Response, routing::get, Router};
use serde_json::{json, Map, Value};

pub(super) fn router() -> Router<AdminServices> {
    Router::new().route("/api/v1/openapi.json", get(document))
}

async fn document() -> Response {
    json_ok(StatusCode::OK, &openapi())
}

#[derive(Clone, Copy)]
enum Access {
    Admin,
    LegacyAdmin,
    Mutation,
    Service,
}

struct OperationSpec {
    path: &'static str,
    method: &'static str,
    success: Option<&'static str>,
    response_schema: Option<&'static str>,
    request_schema: Option<&'static str>,
    access: Access,
    errors: &'static [&'static str],
}

fn openapi() -> Value {
    let mut paths = Map::new();
    for spec in operation_specs() {
        let mut operation = operation(&spec);
        customize_backup_operation(&spec, &mut operation);
        paths
            .entry(spec.path.to_owned())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("path map is an object")
            .insert(spec.method.to_owned(), operation);
    }
    paths.insert(
        "/api/v1/auth/login".to_owned(),
        legacy_operation(
            "200",
            Some("SessionInfo"),
            Some("LegacyLoginRequest"),
            &["401"],
        ),
    );
    paths.insert(
        "/api/v1/auth/bootstrap/begin".to_owned(),
        legacy_operation(
            "201",
            Some("BootstrapBegin"),
            Some("BootstrapBeginRequest"),
            &["409"],
        ),
    );
    paths.insert(
        "/api/v1/auth/bootstrap/confirm".to_owned(),
        legacy_operation("204", None, Some("BootstrapConfirmRequest"), &["401"]),
    );
    paths.insert(
        "/api/v1/auth/session".to_owned(),
        json!({"get": authenticated_legacy_operation("get", "200", Some("SessionInfo"), None, &["401"])}),
    );
    paths.insert(
        "/api/v1/auth/logout".to_owned(),
        json!({"post": authenticated_legacy_operation("post", "204", None, None, &["401", "403"])}),
    );
    json!({
        "openapi": "3.0.3",
        "info": {"title": "BearNet Control Plane", "version": "1"},
        "paths": paths,
        "components": components(),
    })
}

fn operation_specs() -> Vec<OperationSpec> {
    use Access::{Admin, LegacyAdmin, Mutation, Service};
    vec![
        OperationSpec {
            path: "/api/v1/users",
            method: "get",
            success: Some("200"),
            response_schema: Some("UserListResponse"),
            request_schema: None,
            access: Admin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/users",
            method: "post",
            success: Some("201"),
            response_schema: Some("UserResponse"),
            request_schema: Some("UserInput"),
            access: Mutation,
            errors: &["409"],
        },
        OperationSpec {
            path: "/api/v1/users/{id}",
            method: "get",
            success: Some("200"),
            response_schema: Some("UserResponse"),
            request_schema: None,
            access: Admin,
            errors: &["404"],
        },
        OperationSpec {
            path: "/api/v1/users/{id}",
            method: "put",
            success: Some("200"),
            response_schema: Some("UserResponse"),
            request_schema: Some("UserInput"),
            access: Mutation,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/api/v1/users/{id}",
            method: "delete",
            success: Some("204"),
            response_schema: None,
            request_schema: None,
            access: Mutation,
            errors: &["404"],
        },
        OperationSpec {
            path: "/api/v1/users/{id}/disable",
            method: "post",
            success: Some("204"),
            response_schema: None,
            request_schema: Some("EmptyObject"),
            access: Mutation,
            errors: &["404"],
        },
        OperationSpec {
            path: "/api/v1/users/{id}/reset-quota",
            method: "post",
            success: Some("204"),
            response_schema: None,
            request_schema: Some("EmptyObject"),
            access: Mutation,
            errors: &["404"],
        },
        OperationSpec {
            path: "/api/v1/profiles",
            method: "get",
            success: Some("200"),
            response_schema: Some("ProfileListResponse"),
            request_schema: None,
            access: Admin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/profiles",
            method: "post",
            success: Some("201"),
            response_schema: Some("IssuedProfileResponse"),
            request_schema: Some("ProfileCreateRequest"),
            access: Mutation,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/api/v1/profiles/{id}",
            method: "get",
            success: Some("200"),
            response_schema: Some("ProfileResponse"),
            request_schema: None,
            access: Admin,
            errors: &["404"],
        },
        OperationSpec {
            path: "/api/v1/profiles/{id}",
            method: "delete",
            success: Some("204"),
            response_schema: None,
            request_schema: None,
            access: Mutation,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/api/v1/profiles/{id}/reissue",
            method: "post",
            success: Some("200"),
            response_schema: Some("IssuedProfileResponse"),
            request_schema: Some("EmptyObject"),
            access: Mutation,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/api/v1/profiles/{id}/download",
            method: "get",
            success: None,
            response_schema: None,
            request_schema: None,
            access: Admin,
            errors: &["410"],
        },
        OperationSpec {
            path: "/api/v1/settings",
            method: "get",
            success: Some("200"),
            response_schema: Some("SettingsView"),
            request_schema: None,
            access: Admin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/settings",
            method: "put",
            success: Some("200"),
            response_schema: Some("SettingsView"),
            request_schema: Some("SettingsApplyRequest"),
            access: Mutation,
            errors: &["409", "503"],
        },
        OperationSpec {
            path: "/api/v1/audit",
            method: "get",
            success: Some("200"),
            response_schema: Some("AuditPage"),
            request_schema: None,
            access: Admin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/backup",
            method: "post",
            success: Some("200"),
            response_schema: None,
            request_schema: Some("BackupExportRequest"),
            access: Mutation,
            errors: &["400", "413", "500"],
        },
        OperationSpec {
            path: "/api/v1/backup/restore",
            method: "post",
            success: Some("200"),
            response_schema: Some("RestoreReport"),
            request_schema: Some("BackupRestoreRequest"),
            access: Mutation,
            errors: &["400", "413", "500", "503"],
        },
        OperationSpec {
            path: "/api/v1/maintenance/status",
            method: "get",
            success: Some("200"),
            response_schema: Some("MaintenanceApiStatus"),
            request_schema: None,
            access: Admin,
            errors: &["503"],
        },
        OperationSpec {
            path: "/api/v1/maintenance/check-update",
            method: "get",
            success: Some("200"),
            response_schema: Some("MaintenanceApiStatus"),
            request_schema: None,
            access: Admin,
            errors: &["503"],
        },
        OperationSpec {
            path: "/api/v1/maintenance/apply-update",
            method: "post",
            success: Some("200"),
            response_schema: Some("MaintenanceApiStatus"),
            request_schema: Some("EmptyObject"),
            access: Mutation,
            errors: &["503"],
        },
        OperationSpec {
            path: "/api/v1/maintenance/rollback",
            method: "post",
            success: Some("200"),
            response_schema: Some("MaintenanceApiStatus"),
            request_schema: Some("EmptyObject"),
            access: Mutation,
            errors: &["503"],
        },
        OperationSpec {
            path: "/api/v1/maintenance/reconcile",
            method: "post",
            success: Some("200"),
            response_schema: Some("MaintenanceApiStatus"),
            request_schema: Some("MaintenanceReconcileRequest"),
            access: Mutation,
            errors: &["404", "409", "503"],
        },
        OperationSpec {
            path: "/api/v1/metrics/summary",
            method: "get",
            success: Some("200"),
            response_schema: Some("MetricsSummary"),
            request_schema: None,
            access: LegacyAdmin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/metrics/timeseries",
            method: "get",
            success: Some("200"),
            response_schema: Some("MetricsTimeseries"),
            request_schema: None,
            access: LegacyAdmin,
            errors: &[],
        },
        OperationSpec {
            path: "/api/v1/sessions",
            method: "get",
            success: Some("200"),
            response_schema: Some("SessionHistory"),
            request_schema: None,
            access: LegacyAdmin,
            errors: &[],
        },
        OperationSpec {
            path: "/internal/v1/sessions/open",
            method: "post",
            success: Some("200"),
            response_schema: Some("AuthorizationDecision"),
            request_schema: Some("InternalOpenRequest"),
            access: Service,
            errors: &[],
        },
        OperationSpec {
            path: "/internal/v1/sessions/{id}/heartbeat",
            method: "post",
            success: Some("200"),
            response_schema: Some("AuthorizationDecision"),
            request_schema: Some("InternalHeartbeatRequest"),
            access: Service,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/internal/v1/sessions/{id}/close",
            method: "post",
            success: Some("204"),
            response_schema: None,
            request_schema: Some("InternalHeartbeatRequest"),
            access: Service,
            errors: &["404", "409"],
        },
        OperationSpec {
            path: "/internal/v1/metrics/events",
            method: "post",
            success: Some("204"),
            response_schema: None,
            request_schema: Some("InternalEventCounters"),
            access: Service,
            errors: &[],
        },
    ]
}

fn operation(spec: &OperationSpec) -> Value {
    let mut responses = Map::new();
    if let Some(status) = spec.success {
        responses.insert(
            status.to_owned(),
            response(
                "Observed successful response",
                spec.response_schema,
                "ApiError",
            ),
        );
    }
    let error_schema = if matches!(spec.access, Access::Service | Access::LegacyAdmin) {
        "LegacyAuthError"
    } else {
        "ApiError"
    };
    responses.insert(
        "401".to_owned(),
        response("Authentication failed", Some(error_schema), error_schema),
    );
    if matches!(spec.access, Access::Mutation) {
        responses.insert(
            "403".to_owned(),
            response(
                "CSRF or HTTPS validation failed",
                Some("ApiError"),
                "ApiError",
            ),
        );
    }
    for status in spec.errors {
        responses.insert(
            (*status).to_owned(),
            response("Documented route outcome", Some(error_schema), error_schema),
        );
    }
    let security = match spec.access {
        Access::Admin | Access::LegacyAdmin => json!([{"cookieAuth": []}]),
        Access::Mutation => json!([{"cookieAuth": [], "csrfToken": []}]),
        Access::Service => json!([{"serviceToken": []}]),
    };
    let mut operation = json!({"responses": responses, "security": security});
    if spec.path.contains("{id}") {
        operation["parameters"] = json!([{"name":"id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}]);
    }
    if matches!(spec.access, Access::Service) {
        operation["x-loopback-only"] = Value::Bool(true);
    }
    if let Some(schema) = spec.request_schema {
        let mut content = json!({"schema": {"$ref": format!("#/components/schemas/{schema}")}});
        if let Some(example) = request_example(schema) {
            content["example"] = example;
        }
        operation["requestBody"] =
            json!({"required": true, "content": {"application/json": content}});
    }
    operation
}

fn customize_backup_operation(spec: &OperationSpec, operation: &mut Value) {
    if spec.path == "/api/v1/backup" {
        operation["x-max-body-bytes"] = json!(MAX_EXPORT_BODY_BYTES);
        operation["responses"]["200"] = json!({
            "description": "Authenticated age-encrypted node archive",
            "headers": {"Cache-Control": {"schema": {"type": "string"}, "example": "no-store"}},
            "content": {"application/age": {"schema": {"type": "string", "format": "binary"}, "x-max-content-bytes": MAX_ARCHIVE_BYTES}}
        });
    } else if spec.path == "/api/v1/backup/restore" {
        operation["x-max-body-bytes"] = json!(MAX_MULTIPART_BODY_BYTES);
        operation["requestBody"] = json!({
            "required": true,
            "content": {"multipart/form-data": {
                "schema": {"$ref": "#/components/schemas/BackupRestoreRequest"},
                "encoding": {"archive": {"contentType": "application/age"}}
            }}
        });
    }
}

fn response(description: &str, schema: Option<&str>, _error_schema: &str) -> Value {
    let mut response = json!({"description": description});
    if let Some(schema) = schema {
        response["content"] = json!({"application/json": {"schema": {"$ref": format!("#/components/schemas/{schema}")}}});
    }
    response
}

fn legacy_operation(
    success: &str,
    response_schema: Option<&str>,
    request_schema: Option<&str>,
    errors: &[&str],
) -> Value {
    let mut operation =
        authenticated_legacy_operation("post", success, response_schema, request_schema, errors);
    operation["security"] = json!([]);
    json!({"post": operation})
}

fn authenticated_legacy_operation(
    method: &str,
    success: &str,
    response_schema: Option<&str>,
    request_schema: Option<&str>,
    errors: &[&str],
) -> Value {
    let mut responses = Map::new();
    responses.insert(
        success.to_owned(),
        response("Observed auth response", response_schema, "LegacyAuthError"),
    );
    for status in errors {
        responses.insert(
            (*status).to_owned(),
            response(
                "Legacy auth error",
                Some("LegacyAuthError"),
                "LegacyAuthError",
            ),
        );
    }
    let security = if method == "get" {
        json!([{"cookieAuth": []}])
    } else {
        json!([{"cookieAuth": [], "csrfToken": []}])
    };
    let mut operation = json!({
        "responses": responses,
        "security": security,
    });
    if let Some(schema) = request_schema {
        let mut content = json!({"schema": {"$ref": format!("#/components/schemas/{schema}")}});
        if let Some(example) = request_example(schema) {
            content["example"] = example;
        }
        operation["requestBody"] =
            json!({"required": true, "content": {"application/json": content}});
    }
    operation
}

fn request_example(schema: &str) -> Option<Value> {
    match schema {
        "EmptyObject" => Some(json!({})),
        "UserInput" => Some(
            json!({"name":"Alice","expires_at":"2030-01-02T03:04:05Z","quota_bytes":1000,"max_sessions":2}),
        ),
        "ProfileCreateRequest" => Some(json!({"user_id":"123e4567-e89b-42d3-a456-426614174000"})),
        "SettingsApplyRequest" => {
            Some(json!({"expected_revision":1,"settings":complete_settings_example()}))
        }
        "MaintenanceReconcileRequest" => {
            Some(json!({"operation_id":"123e4567-e89b-42d3-a456-426614174000"}))
        }
        "LegacyLoginRequest" => {
            Some(json!({"username":"admin","password":"<password>","totp":"123456"}))
        }
        _ => None,
    }
}

fn complete_settings_example() -> Value {
    json!({
        "admin_port":9443,
        "domain":"vpn.example",
        "panel_url":"https://vpn.example:9443",
        "vpn_url":"https://vpn.example",
        "decoy_url":"https://decoy.example/news",
        "public_udp_endpoint":"192.0.2.20:51820",
        "direct_udp_listen":"0.0.0.0:51820",
        "relay_listen":"127.0.0.1:51821",
        "gateway_listen":"127.0.0.1:8443",
        "gateway_upstream":"127.0.0.1:51821",
        "dns_servers":["1.1.1.1","2606:4700:4700::1111"],
        "mtu":1420,
        "retention_days":30,
        "websocket_path":"/private-relay"
    })
}

fn components() -> Value {
    let mut schemas = json!({
            "ApiError": {"type":"object","additionalProperties":false,"required":["code","message"],"properties":{"code":{"type":"string"},"message":{"type":"string"}},"example":{"code":"invalid_csrf","message":"Проверка CSRF не пройдена"}},
            "LegacyAuthError": {"type":"object","additionalProperties":false,"required":["error"],"properties":{"error":{"type":"string"}},"example":{"error":"authentication failed"}},
            "EmptyObject": {"type":"object","additionalProperties":false},
            "UserInput": {"type":"object","additionalProperties":false,"required":["name","expires_at","quota_bytes","max_sessions"],"properties":{"name":{"type":"string","minLength":1,"maxLength":200,"description":"Trimmed 1–200 Unicode scalar characters; longer values are rejected without truncation."},"expires_at":{"type":"string","format":"date-time","nullable":true},"quota_bytes":{"type":"integer","minimum":0,"nullable":true},"max_sessions":{"type":"integer","minimum":1}}},
            "UserResponse": {"type":"object","required":["id","name","enabled","expires_at","quota_bytes","used_bytes","max_sessions","created_at"],"properties":{"id":{"type":"string","format":"uuid"},"name":{"type":"string","description":"Stored name; a legacy value over 200 scalars is preserved read-only and must be shortened for an edit."},"enabled":{"type":"boolean"},"expires_at":{"type":"string","format":"date-time","nullable":true},"quota_bytes":{"type":"integer","nullable":true},"used_bytes":{"type":"integer"},"max_sessions":{"type":"integer"},"created_at":{"type":"string","format":"date-time"}}},
            "UserListResponse": {"type":"object","required":["users","total","page","page_size"],"properties":{"users":{"type":"array","items":{"$ref":"#/components/schemas/UserResponse"}},"total":{"type":"integer"},"page":{"type":"integer"},"page_size":{"type":"integer","maximum":100}}},
            "ProfileCreateRequest": {"type":"object","additionalProperties":false,"required":["user_id"],"properties":{"user_id":{"type":"string","format":"uuid"}}},
            "ProfileResponse": {"type":"object","required":["id","user_id","public_key","tunnel_ips","created_at","revoked_at"],"properties":{"id":{"type":"string","format":"uuid"},"user_id":{"type":"string","format":"uuid"},"public_key":{"type":"string"},"tunnel_ips":{"type":"array","items":{"type":"string"}},"created_at":{"type":"string","format":"date-time"},"revoked_at":{"type":"string","format":"date-time","nullable":true}}},
            "ProfileListResponse": {"type":"object","required":["profiles","total","page","page_size"],"properties":{"profiles":{"type":"array","items":{"$ref":"#/components/schemas/ProfileResponse"}},"total":{"type":"integer"},"page":{"type":"integer"},"page_size":{"type":"integer","maximum":100}}},
            "OneTimeProfileDownload": {"type":"object","additionalProperties":false,"required":["filename","contents"],"properties":{"filename":{"type":"string"},"contents":{"type":"string","description":"Flat .bearnet v1 JSON returned only by create/reissue"}}},
            "IssuedProfileResponse": {"type":"object","required":["profile","download"],"properties":{"profile":{"$ref":"#/components/schemas/ProfileResponse"},"download":{"$ref":"#/components/schemas/OneTimeProfileDownload"}}},
            "SettingsInput": {"type":"object","additionalProperties":false,"required":["admin_port","domain","panel_url","vpn_url","decoy_url","public_udp_endpoint","direct_udp_listen","relay_listen","gateway_listen","gateway_upstream","dns_servers","mtu","retention_days","websocket_path"],"properties":{"admin_port":{"type":"integer","minimum":1024,"maximum":65535},"domain":{"type":"string"},"panel_url":{"type":"string","format":"uri"},"vpn_url":{"type":"string","format":"uri"},"decoy_url":{"type":"string","format":"uri"},"public_udp_endpoint":{"type":"string"},"direct_udp_listen":{"type":"string"},"relay_listen":{"type":"string"},"gateway_listen":{"type":"string"},"gateway_upstream":{"type":"string"},"dns_servers":{"type":"array","minItems":1,"maxItems":4,"items":{"type":"string"}},"mtu":{"type":"integer","minimum":1280,"maximum":65517},"retention_days":{"type":"integer","minimum":1,"maximum":3650},"websocket_path":{"type":"string"}}},
            "SettingsApplyRequest": {"type":"object","additionalProperties":false,"required":["expected_revision","settings"],"properties":{"expected_revision":{"type":"integer","minimum":1},"settings":{"$ref":"#/components/schemas/SettingsInput"}}},
            "SettingsView": {"type":"object","additionalProperties":false,"required":["revision","restart_required","settings"],"properties":{"revision":{"type":"integer"},"restart_required":{"type":"boolean","description":"True after a committed apply: the retiring process is fenced and the full node must be restarted before normal use."},"settings":{"$ref":"#/components/schemas/SettingsInput"}}},
            "AuditPage": {"type":"object","required":["events","total","page","page_size"],"properties":{"events":{"type":"array","items":{"$ref":"#/components/schemas/AuditEvent"}},"total":{"type":"integer"},"page":{"type":"integer"},"page_size":{"type":"integer","maximum":100}}},
            "AuditEvent": {"type":"object","required":["id","created_at","actor","action","entity_id","metadata"],"properties":{"id":{"type":"integer"},"created_at":{"type":"string","format":"date-time"},"actor":{"type":"string"},"action":{"type":"string"},"entity_id":{"type":"string","format":"uuid","nullable":true},"metadata":{"type":"object","description":"Allowlisted revision or changed-field names only"}}},
            "MaintenanceStatus": {"type":"object","required":["state","current_version","available_version"],"properties":{"state":{"type":"string","enum":["healthy","update_available","applying","failed"]},"current_version":{"type":"string","nullable":true},"available_version":{"type":"string","nullable":true},"receipt":{"$ref":"#/components/schemas/MaintenanceOperationReceipt"}}}
    });
    let transport = json!({
            "SessionInfo": {"type":"object","required":["username","csrf_token","expires_at"],"properties":{"username":{"type":"string"},"csrf_token":{"type":"string"},"expires_at":{"type":"string","format":"date-time"}}},
            "LegacyLoginRequest": {"type":"object","additionalProperties":false,"required":["username","password","totp"],"properties":{"username":{"type":"string"},"password":{"type":"string","format":"password"},"totp":{"type":"string"}}},
            "BootstrapBeginRequest": {"type":"object","additionalProperties":false,"required":["username"],"properties":{"username":{"type":"string"}}},
            "BootstrapBegin": {"type":"object","description":"One-time bootstrap secret response; never log or persist in browser storage"},
            "BootstrapConfirmRequest": {"type":"object","additionalProperties":false,"required":["bootstrap_token","password","new_password","totp"],"properties":{"bootstrap_token":{"type":"string"},"password":{"type":"string","format":"password"},"new_password":{"type":"string","format":"password"},"totp":{"type":"string"}}},
            "MetricsSummary": {"type":"object"},"MetricsTimeseries": {"type":"object"},"SessionHistory": {"type":"object"},"AuthorizationDecision": {"type":"object"},
            "InternalOpenRequest": {"type":"object","additionalProperties":false,"required":["profile_id","request_id","transport"],"properties":{"profile_id":{"type":"string","format":"uuid"},"request_id":{"type":"string","format":"uuid"},"transport":{"type":"string","enum":["udp","https"]}}},
            "InternalHeartbeatRequest": {"type":"object","additionalProperties":false,"required":["request_id","ip_bytes_in_delta","ip_bytes_out_delta"],"properties":{"request_id":{"type":"string","format":"uuid"},"ip_bytes_in_delta":{"type":"integer","minimum":0},"ip_bytes_out_delta":{"type":"integer","minimum":0}}},
            "InternalEventCounters": {"type":"object","additionalProperties":false,"required":["source_id","transport","reconnects","handshake_errors"],"properties":{"source_id":{"type":"string","format":"uuid"},"transport":{"type":"string","enum":["udp","https"]},"reconnects":{"type":"integer","minimum":0},"handshake_errors":{"type":"integer","minimum":0}}}
    });
    let recovery = json!({
        "MaintenanceOperationReceipt": {"type":"object","additionalProperties":false,"description":"An exact not_received receipt durably fences late apply/rollback with the same UUID and kind.","required":["operation_id","operation","outcome"],"properties":{"operation_id":{"type":"string","format":"uuid"},"operation":{"type":"string","enum":["apply_update","rollback"]},"outcome":{"type":"string","enum":["accepted","completed","failed","not_received"]}}},
        "MaintenanceRecoveryMetadata": {"type":"object","required":["operation_id","operation","state"],"properties":{"operation_id":{"type":"string","format":"uuid"},"operation":{"type":"string","enum":["apply_update","rollback"]},"state":{"type":"string","enum":["pending","recovery_required"]}}},
        "MaintenanceRecovery": {"type":"object","required":["required","operations"],"properties":{"required":{"type":"boolean"},"operations":{"type":"array","items":{"$ref":"#/components/schemas/MaintenanceRecoveryMetadata"}}}},
        "MaintenanceApiStatus": {"type":"object","required":["state","current_version","available_version","recovery"],"properties":{"state":{"type":"string","enum":["healthy","update_available","applying","failed"]},"current_version":{"type":"string","nullable":true},"available_version":{"type":"string","nullable":true},"receipt":{"$ref":"#/components/schemas/MaintenanceOperationReceipt"},"recovery":{"$ref":"#/components/schemas/MaintenanceRecovery"}}},
        "MaintenanceReconcileRequest": {"type":"object","additionalProperties":false,"properties":{"operation_id":{"type":"string","format":"uuid"}},"description":"Empty object selects the sole unresolved operation; otherwise supply its UUID. Panel-supplied outcomes are not accepted."},
        "BackupExportRequest": {"type":"object","additionalProperties":false,"required":["password","totp","passphrase"],"properties":{"password":{"type":"string","format":"password","maxLength":128},"totp":{"type":"string","pattern":"^[0-9]{6}$"},"passphrase":{"type":"string","format":"password","minLength":1,"maxLength":1024}}},
        "BackupRestoreRequest": {"type":"object","additionalProperties":false,"required":["password","totp","passphrase","archive"],"properties":{"password":{"type":"string","format":"password","maxLength":128},"totp":{"type":"string","pattern":"^[0-9]{6}$"},"passphrase":{"type":"string","format":"password","minLength":1,"maxLength":1024},"archive":{"type":"string","format":"binary","description":"Age archive bytes; version 1 has three control-only entries or four full-node entries including server.toml; maximum 268435456 bytes before bounded multipart overhead"}}},
        "RestoreReport": {"type":"object","additionalProperties":false,"required":["restart_required","users","profiles"],"properties":{"restart_required":{"type":"boolean","enum":[true]},"users":{"type":"integer","minimum":0},"profiles":{"type":"integer","minimum":0}}}
    });
    schemas
        .as_object_mut()
        .expect("schema map is an object")
        .extend(
            transport
                .as_object()
                .expect("transport schemas are an object")
                .clone(),
        );
    schemas
        .as_object_mut()
        .expect("schema map is an object")
        .extend(
            recovery
                .as_object()
                .expect("recovery schemas are an object")
                .clone(),
        );
    json!({
        "securitySchemes": {
            "cookieAuth": {"type":"apiKey","in":"cookie","name":"bearnet_admin_session"},
            "csrfToken": {"type":"apiKey","in":"header","name":"X-CSRF-Token"},
            "serviceToken": {"type":"http","scheme":"bearer"}
        },
        "schemas": schemas
    })
}
