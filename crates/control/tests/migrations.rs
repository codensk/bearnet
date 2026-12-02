use bearnet_control::{ControlDb, NewUser};
use bearnet_protocol::ProfileId;
use rusqlite::{params, Connection};
use std::path::PathBuf;
use tempfile::{tempdir, TempDir};
use uuid::Uuid;

fn database() -> (TempDir, ControlDb, PathBuf) {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let db = ControlDb::open(&path).unwrap();
    (directory, db, path)
}

fn new_user(name: &str) -> NewUser {
    NewUser {
        name: name.to_owned(),
        expires_at: None,
        quota_bytes: Some(1_000),
        max_sessions: 2,
    }
}

#[test]
fn fresh_migration_creates_versioned_schema_in_wal_mode() {
    let (_directory, db, path) = database();

    db.migrate().unwrap();

    let connection = Connection::open(path).unwrap();
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 8);
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "wal");

    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap();
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    for expected in [
        "users",
        "profiles",
        "profile_usage",
        "runtime_outbox",
        "control_sessions",
        "session_accounting",
        "metric_rollups",
        "metric_session_cursors",
        "metric_event_cursors",
        "settings_revisions",
        "audit_events",
        "maintenance_operations",
    ] {
        assert!(
            tables.iter().any(|table| table == expected),
            "missing {expected}"
        );
    }
}

#[test]
fn v1_profiles_gain_public_material_columns_without_secret_backfill() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE profiles (id TEXT PRIMARY KEY, user_id TEXT NOT NULL) STRICT;\
                 INSERT INTO profiles (id, user_id) VALUES ('legacy-profile', 'legacy-user');\
                 PRAGMA user_version = 1;",
            )
            .unwrap();
    }
    let db = ControlDb::open(&path).unwrap();

    db.migrate().unwrap();

    let connection = Connection::open(path).unwrap();
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    let stored: (String, Option<Vec<u8>>, Option<Vec<u8>>) = connection
        .query_row(
            "SELECT id, public_key, credential_hash FROM profiles",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(version, 8);
    assert_eq!(stored, ("legacy-profile".to_owned(), None, None));
}

#[test]
fn v4_sessions_backfill_lease_from_their_start_timestamp() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let user_id = Uuid::from_u128(41);
    let profile_id = Uuid::from_u128(42);
    let session_id = Uuid::from_u128(43);
    let started_at = "2026-01-02T03:04:05.000000Z";
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(concat!(
                include_str!("../migrations/0001_initial.sql"),
                include_str!("../migrations/0002_profiles.sql"),
                include_str!("../migrations/0003_runtime_outbox.sql"),
                include_str!("../migrations/0004_authorization.sql"),
            ))
            .unwrap();
        connection
            .execute(
                "INSERT INTO users (\
                    id, name, normalized_name, enabled, expires_at, quota_bytes, used_bytes, max_sessions, created_at\
                 ) VALUES (?1, 'Alice', 'alice', 1, NULL, NULL, 0, 1, ?2)",
                params![user_id.to_string(), started_at],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO profiles (id, user_id) VALUES (?1, ?2)",
                params![profile_id.to_string(), user_id.to_string()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO control_sessions (\
                    id, open_request_id, profile_id, user_id, started_at, ip_bytes_in, ip_bytes_out\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0)",
                params![
                    session_id.to_string(),
                    Uuid::from_u128(44).to_string(),
                    profile_id.to_string(),
                    user_id.to_string(),
                    started_at,
                ],
            )
            .unwrap();
        connection
            .execute_batch("PRAGMA user_version = 4;")
            .unwrap();
    }
    let db = ControlDb::open(&path).unwrap();

    db.migrate().unwrap();

    let connection = Connection::open(path).unwrap();
    let (version, last_heartbeat_at): (i64, String) = connection
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version), last_heartbeat_at \
             FROM control_sessions WHERE id = ?1",
            [session_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(version, 8);
    assert_eq!(last_heartbeat_at, started_at);
}

#[test]
fn repeated_migration_preserves_existing_users() {
    let (_directory, db, _path) = database();
    db.migrate().unwrap();
    let created = db.create_user(new_user("Alice")).unwrap();

    db.migrate().unwrap();
    db.migrate().unwrap();

    let users = db.list_users().unwrap();
    assert_eq!(users, vec![created]);
}

#[test]
fn failed_migration_rolls_back_partial_schema_and_version() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE profiles (id TEXT PRIMARY KEY); PRAGMA user_version = 0;")
            .unwrap();
    }
    let db = ControlDb::open(&path).unwrap();

    assert!(db.migrate().is_err());

    let connection = Connection::open(path).unwrap();
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 0);
    let users_tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(users_tables, 0);
}

#[test]
fn foreign_keys_reject_orphan_profiles() {
    let (_directory, db, path) = database();
    db.migrate().unwrap();
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();

    let result = connection.execute(
        "INSERT INTO profiles (id, user_id) VALUES (?1, ?2)",
        params![
            ProfileId(Uuid::new_v4()).0.to_string(),
            Uuid::new_v4().to_string()
        ],
    );

    assert!(result.is_err());
}

#[test]
fn sqlite_constraints_reject_invalid_quota_usage_and_session_limits() {
    let (_directory, db, path) = database();
    db.migrate().unwrap();
    let user = db.create_user(new_user("Alice")).unwrap();
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    let user_id = user.id.0.to_string();

    for sql in [
        "UPDATE users SET quota_bytes = -1 WHERE id = ?1",
        "UPDATE users SET used_bytes = -1 WHERE id = ?1",
        "UPDATE users SET max_sessions = 0 WHERE id = ?1",
    ] {
        assert!(connection.execute(sql, params![user_id]).is_err(), "{sql}");
    }

    let profile_id = ProfileId(Uuid::new_v4()).0.to_string();
    connection
        .execute(
            "INSERT INTO profiles (id, user_id) VALUES (?1, ?2)",
            params![profile_id, user_id],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO profile_usage (profile_id, used_bytes) VALUES (?1, 0)",
            params![profile_id],
        )
        .unwrap();
    assert!(connection
        .execute(
            "UPDATE profile_usage SET used_bytes = -1 WHERE profile_id = ?1",
            params![profile_id],
        )
        .is_err());
}

#[test]
fn schema_contains_no_network_history_columns() {
    let (_directory, db, path) = database();
    db.migrate().unwrap();
    let connection = Connection::open(path).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    for table in tables {
        let quoted_table = table.replace('"', "\"\"");
        let mut columns_statement = connection
            .prepare(&format!("PRAGMA table_info(\"{quoted_table}\")"))
            .unwrap();
        let columns = columns_statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        for column in columns {
            let column = column.to_ascii_lowercase();
            let forbidden = [
                "source_ip",
                "src_ip",
                "source_address",
                "source_port",
                "src_port",
                "destination_ip",
                "dest_ip",
                "dst_ip",
                "destination_address",
                "destination_port",
                "dest_port",
                "dst_port",
                "dns_history",
                "dns_query",
                "dns_queries",
                "payload",
            ];
            assert!(
                !forbidden.iter().any(|needle| column.contains(needle)),
                "forbidden column {table}.{column}"
            );
        }
    }
}
