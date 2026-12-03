use bearnet_control::{ControlDb, ControlSessionId, Error, NewUser, User, UserId};
use bearnet_protocol::{ProfileId, SessionId};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{params, Connection};
use std::any::TypeId;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration as StdDuration;
use tempfile::{tempdir, TempDir};
use uuid::Uuid;

fn database() -> (TempDir, ControlDb, PathBuf) {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let db = ControlDb::open(&path).unwrap();
    db.migrate().unwrap();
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

fn find_user(db: &ControlDb, id: UserId) -> User {
    db.list_users()
        .unwrap()
        .into_iter()
        .find(|user| user.id == id)
        .unwrap()
}

fn insert_profile(connection: &Connection, user_id: UserId, profile_id: ProfileId) {
    connection
        .execute(
            "INSERT INTO profiles (id, user_id) VALUES (?1, ?2)",
            params![profile_id.0.to_string(), user_id.0.to_string()],
        )
        .unwrap();
}

fn insert_usage(connection: &Connection, profile_id: ProfileId, used_bytes: i64) {
    connection
        .execute(
            "INSERT INTO profile_usage (profile_id, used_bytes) VALUES (?1, ?2)",
            params![profile_id.0.to_string(), used_bytes],
        )
        .unwrap();
}

#[test]
fn control_ids_are_distinct_from_protocol_and_wire_ids() {
    assert_ne!(TypeId::of::<UserId>(), TypeId::of::<ProfileId>());
    assert_ne!(TypeId::of::<ControlSessionId>(), TypeId::of::<SessionId>());
    assert_ne!(TypeId::of::<ControlSessionId>(), TypeId::of::<UserId>());
}

#[test]
fn created_user_round_trips_fields_and_iso_utc_timestamps() {
    let (_directory, db, path) = database();
    let expires_at = "2030-01-02T03:04:05Z".parse::<DateTime<Utc>>().unwrap();
    let before = Utc::now() - Duration::seconds(1);

    let created = db
        .create_user(NewUser {
            name: "  Alice  ".to_owned(),
            expires_at: Some(expires_at),
            quota_bytes: Some(4_096),
            max_sessions: 3,
        })
        .unwrap();
    let after = Utc::now() + Duration::seconds(1);

    assert_eq!(created.name, "Alice");
    assert!(created.enabled);
    assert_eq!(created.expires_at, Some(expires_at));
    assert_eq!(created.quota_bytes, Some(4_096));
    assert_eq!(created.used_bytes, 0);
    assert_eq!(created.max_sessions, 3);
    assert!(created.created_at >= before && created.created_at <= after);
    assert_eq!(find_user(&db, created.id), created);

    let connection = Connection::open(path).unwrap();
    let (created_raw, expires_raw): (String, String) = connection
        .query_row(
            "SELECT created_at, expires_at FROM users WHERE id = ?1",
            params![created.id.0.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        created_raw,
        created
            .created_at
            .to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    assert!(created_raw.ends_with('Z'));
    assert_eq!(
        DateTime::parse_from_rfc3339(&created_raw)
            .unwrap()
            .offset()
            .local_minus_utc(),
        0
    );
    assert_eq!(expires_raw, "2030-01-02T03:04:05.000000Z");
}

#[test]
fn normalized_names_are_unique_for_create_and_update() {
    let (_directory, db, _path) = database();
    let alice = db.create_user(new_user("Alice")).unwrap();
    let bob = db.create_user(new_user("Bob")).unwrap();

    assert!(matches!(
        db.create_user(new_user("  aLiCe  ")),
        Err(Error::DuplicateName)
    ));
    assert!(matches!(
        db.update_user(bob.id, new_user(" ALICE ")),
        Err(Error::DuplicateName)
    ));
    assert_eq!(find_user(&db, alice.id).name, "Alice");
    assert_eq!(find_user(&db, bob.id).name, "Bob");
}

#[test]
fn invalid_names_session_limits_and_unrepresentable_quotas_are_rejected() {
    let (_directory, db, _path) = database();

    assert!(matches!(
        db.create_user(new_user(" \n\t ")),
        Err(Error::InvalidName)
    ));
    let mut zero_sessions = new_user("zero");
    zero_sessions.max_sessions = 0;
    assert!(matches!(
        db.create_user(zero_sessions),
        Err(Error::InvalidMaxSessions)
    ));
    let mut oversized_quota = new_user("overflow");
    oversized_quota.quota_bytes = Some(u64::MAX);
    assert!(matches!(
        db.create_user(oversized_quota),
        Err(Error::IntegerOverflow {
            field: "quota_bytes"
        })
    ));

    let user = db.create_user(new_user("valid")).unwrap();
    let mut invalid_update = new_user("valid");
    invalid_update.max_sessions = 0;
    assert!(matches!(
        db.update_user(user.id, invalid_update),
        Err(Error::InvalidMaxSessions)
    ));
    assert_eq!(find_user(&db, user.id).max_sessions, 2);
}

#[test]
fn legacy_over_limit_names_are_preserved_for_read_disable_delete_and_must_be_shortened_on_edit() {
    let (_directory, db, path) = database();
    let legacy_name = "王".repeat(201);
    let mut connection = Connection::open(path).unwrap();
    let transaction = connection.transaction().unwrap();
    let mut legacy_ids = Vec::new();
    for index in 0..2 {
        let id = UserId(Uuid::new_v4());
        legacy_ids.push(id);
        transaction
            .execute(
                "INSERT INTO users (\
                    id, name, normalized_name, enabled, expires_at, quota_bytes, used_bytes, max_sessions, created_at\
                 ) VALUES (?1, ?2, ?3, 1, NULL, NULL, 0, 2, ?4)",
                params![
                    id.0.to_string(),
                    legacy_name,
                    format!("legacy-{index}"),
                    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
                ],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    drop(connection);

    assert_eq!(db.user(legacy_ids[0]).unwrap().name, legacy_name);
    assert!(matches!(
        db.update_user(legacy_ids[0], new_user(&legacy_name)),
        Err(Error::InvalidName)
    ));
    assert_eq!(db.user(legacy_ids[0]).unwrap().name, legacy_name);
    let shortened = "王".repeat(200);
    let updated = db
        .update_user(legacy_ids[0], new_user(&format!("  {shortened}  ")))
        .unwrap();
    assert_eq!(updated.name, shortened);

    assert_eq!(db.user(legacy_ids[1]).unwrap().name, legacy_name);
    db.disable_user(legacy_ids[1]).unwrap();
    assert!(!db.user(legacy_ids[1]).unwrap().enabled);
    assert_eq!(db.user(legacy_ids[1]).unwrap().name, legacy_name);
    db.delete_user(legacy_ids[1]).unwrap();
    assert!(matches!(db.user(legacy_ids[1]), Err(Error::UserNotFound)));
}

#[test]
fn usage_aggregates_across_two_profiles_and_only_manual_reset_clears_it() {
    let (_directory, db, path) = database();
    let user = db.create_user(new_user("Alice")).unwrap();
    let first = ProfileId(Uuid::from_u128(1));
    let second = ProfileId(Uuid::from_u128(2));
    let mut connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    let transaction = connection.transaction().unwrap();
    insert_profile(&transaction, user.id, first);
    insert_profile(&transaction, user.id, second);
    insert_usage(&transaction, first, 25);
    insert_usage(&transaction, second, 35);
    transaction.commit().unwrap();
    assert_eq!(find_user(&db, user.id).used_bytes, 60);

    let updated = db
        .update_user(
            user.id,
            NewUser {
                name: "Alice renamed".to_owned(),
                expires_at: Some("2031-02-03T04:05:06Z".parse().unwrap()),
                quota_bytes: Some(9_000),
                max_sessions: 7,
            },
        )
        .unwrap();
    assert_eq!(updated.used_bytes, 60);
    assert_eq!(updated.created_at, user.created_at);
    db.disable_user(user.id).unwrap();
    let disabled = find_user(&db, user.id);
    assert!(!disabled.enabled);
    assert_eq!(disabled.used_bytes, 60);

    db.reset_user_quota(user.id).unwrap();

    assert_eq!(find_user(&db, user.id).used_bytes, 0);
    let stored_usage: i64 = connection
        .query_row(
            "SELECT sum(used_bytes) FROM profile_usage WHERE profile_id IN (?1, ?2)",
            params![first.0.to_string(), second.0.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_usage, 0);
    assert_eq!(find_user(&db, user.id).quota_bytes, Some(9_000));
}

#[test]
fn usage_updates_and_profile_deletion_keep_the_user_aggregate_consistent() {
    let (_directory, db, path) = database();
    let user = db.create_user(new_user("Alice")).unwrap();
    let first = ProfileId(Uuid::from_u128(11));
    let second = ProfileId(Uuid::from_u128(12));
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    insert_profile(&connection, user.id, first);
    insert_profile(&connection, user.id, second);
    insert_usage(&connection, first, 10);
    insert_usage(&connection, second, 20);
    assert_eq!(find_user(&db, user.id).used_bytes, 30);

    connection
        .execute(
            "UPDATE profile_usage SET used_bytes = 15 WHERE profile_id = ?1",
            params![first.0.to_string()],
        )
        .unwrap();
    assert_eq!(find_user(&db, user.id).used_bytes, 35);
    connection
        .execute(
            "DELETE FROM profiles WHERE id = ?1",
            params![second.0.to_string()],
        )
        .unwrap();
    assert_eq!(find_user(&db, user.id).used_bytes, 15);
    connection
        .execute(
            "DELETE FROM profiles WHERE id = ?1",
            params![first.0.to_string()],
        )
        .unwrap();
    assert_eq!(find_user(&db, user.id).used_bytes, 0);
}

#[test]
fn deleting_a_user_cascades_profiles_and_usage() {
    let (_directory, db, path) = database();
    let user = db.create_user(new_user("Alice")).unwrap();
    let profile = ProfileId(Uuid::from_u128(21));
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    insert_profile(&connection, user.id, profile);
    insert_usage(&connection, profile, 50);

    db.delete_user(user.id).unwrap();

    for table in ["profiles", "profile_usage"] {
        let count: i64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    assert!(matches!(db.delete_user(user.id), Err(Error::UserNotFound)));
}

#[test]
fn concurrent_repositories_enforce_unique_names_without_busy_errors() {
    let (_directory, db, path) = database();
    let first_db = ControlDb::open(&path).unwrap();
    let second_db = ControlDb::open(&path).unwrap();
    let barrier = Arc::new(Barrier::new(2));

    let first = thread::spawn({
        let barrier = Arc::clone(&barrier);
        move || {
            barrier.wait();
            let duplicate = first_db.create_user(new_user(" Collision "));
            for index in 0..10 {
                first_db
                    .create_user(new_user(&format!("first-{index}")))
                    .unwrap();
            }
            duplicate
        }
    });
    let second = thread::spawn({
        let barrier = Arc::clone(&barrier);
        move || {
            barrier.wait();
            let duplicate = second_db.create_user(new_user("collision"));
            for index in 0..10 {
                second_db
                    .create_user(new_user(&format!("second-{index}")))
                    .unwrap();
            }
            duplicate
        }
    });

    let first_duplicate = first.join().unwrap();
    let second_duplicate = second.join().unwrap();
    assert_ne!(first_duplicate.is_ok(), second_duplicate.is_ok());
    for result in [first_duplicate, second_duplicate] {
        if let Err(error) = result {
            assert!(matches!(error, Error::DuplicateName), "{error}");
        }
    }
    assert_eq!(db.list_users().unwrap().len(), 21);
}

#[test]
fn concurrent_usage_writers_cannot_lose_user_counter_updates() {
    let (_directory, db, path) = database();
    let user = db.create_user(new_user("Alice")).unwrap();
    let profile = ProfileId(Uuid::from_u128(31));
    let setup = Connection::open(&path).unwrap();
    setup.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    insert_profile(&setup, user.id, profile);
    drop(setup);
    let barrier = Arc::new(Barrier::new(2));

    let writers: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            let profile_id = profile.0.to_string();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let connection = Connection::open(path).unwrap();
                connection.busy_timeout(StdDuration::from_secs(5)).unwrap();
                barrier.wait();
                for _ in 0..50 {
                    connection
                        .execute(
                            "INSERT INTO profile_usage (profile_id, used_bytes) VALUES (?1, 1) \
                             ON CONFLICT(profile_id) DO UPDATE SET used_bytes = used_bytes + 1",
                            params![profile_id],
                        )
                        .unwrap();
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }

    assert_eq!(find_user(&db, user.id).used_bytes, 100);
}
