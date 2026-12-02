use bearnet_control::{
    ControlDb, Error, IpamConfig, NewUser, ProfileService, ProfileServiceConfig, RuntimeSnapshot,
};
use bearnet_protocol::IdentityKeyPair;
use rusqlite::Connection;
use std::{
    collections::HashSet,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
};
use tempfile::{tempdir, TempDir};

fn config(runtime_path: PathBuf, ipv4: &str, ipv6: &str) -> ProfileServiceConfig {
    let mut config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x31; 32])
            .unwrap()
            .public_key(),
        "192.0.2.1:51820",
        runtime_path,
    );
    config.ipam = IpamConfig::new(ipv4, ipv6).unwrap();
    config
}

fn database(directory: &TempDir) -> (Arc<ControlDb>, PathBuf, bearnet_control::UserId) {
    let path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let user = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: None,
            quota_bytes: None,
            max_sessions: 10,
        })
        .unwrap();
    (db, path, user.id)
}

#[test]
fn independent_services_allocate_unique_ipv4_and_ipv6_addresses_concurrently() {
    let directory = tempdir().unwrap();
    let (db, database_path, user_id) = database(&directory);
    let runtime_path = directory.path().join("runtime.json");
    let barrier = Arc::new(Barrier::new(8));
    let workers = (0..8)
        .map(|_| {
            let database_path = database_path.clone();
            let runtime_path = runtime_path.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let db = Arc::new(ControlDb::open(database_path).unwrap());
                db.migrate().unwrap();
                let service =
                    ProfileService::new(db, config(runtime_path, "10.20.0.0/28", "fd00:20::/124"))
                        .unwrap();
                barrier.wait();
                service.create(user_id).unwrap()
            })
        })
        .collect::<Vec<_>>();
    let issued = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();

    let addresses = issued
        .iter()
        .map(|issued| issued.profile.tunnel_ips.clone())
        .collect::<HashSet<_>>();
    assert_eq!(addresses.len(), 8);
    assert!(issued.iter().all(|issued| {
        issued.profile.tunnel_ips.len() == 2
            && matches!(issued.profile.tunnel_ips[0], IpAddr::V4(_))
            && matches!(issued.profile.tunnel_ips[1], IpAddr::V6(_))
    }));
    let profiles = db.list_users().unwrap();
    assert_eq!(profiles[0].used_bytes, 0);
    let snapshot = RuntimeSnapshot::load(runtime_path).unwrap();
    assert_eq!(snapshot.revision, 8);
    assert_eq!(snapshot.profiles.len(), 8);
    let snapshot_addresses = snapshot
        .profiles
        .iter()
        .map(|profile| profile.tunnel_ips.clone())
        .collect::<HashSet<_>>();
    assert_eq!(snapshot_addresses, addresses);
}

#[test]
fn revocation_releases_the_lowest_addresses_for_safe_reuse() {
    let directory = tempdir().unwrap();
    let (db, _, user_id) = database(&directory);
    let runtime_path = directory.path().join("runtime.json");
    let service = ProfileService::new(
        db,
        config(runtime_path.clone(), "10.30.0.0/30", "fd00:30::/126"),
    )
    .unwrap();
    let first = service.create(user_id).unwrap();
    let second = service.create(user_id).unwrap();
    assert_eq!(
        first.profile.tunnel_ips,
        vec![
            "10.30.0.2".parse::<IpAddr>().unwrap(),
            "fd00:30::2".parse::<IpAddr>().unwrap()
        ]
    );
    assert_eq!(
        second.profile.tunnel_ips,
        vec![
            "10.30.0.3".parse::<IpAddr>().unwrap(),
            "fd00:30::3".parse::<IpAddr>().unwrap()
        ]
    );

    service.revoke(first.profile.id).unwrap();
    let replacement = service.create(user_id).unwrap();

    assert_ne!(replacement.profile.id, first.profile.id);
    assert_ne!(replacement.profile.id, second.profile.id);
    assert_eq!(replacement.profile.tunnel_ips, first.profile.tunnel_ips);
    let snapshot = RuntimeSnapshot::load(runtime_path).unwrap();
    assert_eq!(snapshot.profiles.len(), 2);
    assert!(!snapshot
        .profiles
        .iter()
        .any(|profile| profile.id == first.profile.id.0));
    let active = snapshot
        .profiles
        .iter()
        .flat_map(|profile| profile.tunnel_ips.clone())
        .collect::<HashSet<_>>();
    assert_eq!(active.len(), 4);
}

#[test]
fn exhausted_pools_roll_back_the_profile_and_runtime_revision() {
    let directory = tempdir().unwrap();
    let (_db, database_path, user_id) = database(&directory);
    let runtime_path = directory.path().join("runtime.json");
    let service = ProfileService::new(
        Arc::new(ControlDb::open(&database_path).unwrap()),
        config(runtime_path.clone(), "10.40.0.0/30", "fd00:40::/126"),
    )
    .unwrap();
    service.create(user_id).unwrap();
    service.create(user_id).unwrap();
    let before = RuntimeSnapshot::load(&runtime_path).unwrap();

    assert!(matches!(
        service.create(user_id),
        Err(Error::AddressPoolExhausted)
    ));

    let after = RuntimeSnapshot::load(&runtime_path).unwrap();
    assert_eq!(after, before);
    let connection = Connection::open(database_path).unwrap();
    let profiles: i64 = connection
        .query_row("SELECT count(*) FROM profiles", [], |row| row.get(0))
        .unwrap();
    assert_eq!(profiles, 2);
}

#[test]
fn malformed_or_host_bit_pools_are_rejected() {
    for (ipv4, ipv6) in [
        ("not-a-network", "fd00::/64"),
        ("10.0.0.0/33", "fd00::/64"),
        ("10.0.0.0/31", "fd00::/64"),
        ("10.0.0.1/24", "fd00::/64"),
        ("10.0.0.0/24", "not-a-network"),
        ("10.0.0.0/24", "fd00::/129"),
        ("10.0.0.0/24", "fd00::/127"),
        ("10.0.0.0/24", "fd00::1/64"),
    ] {
        assert!(IpamConfig::new(ipv4, ipv6).is_err(), "{ipv4} {ipv6}");
    }
}
