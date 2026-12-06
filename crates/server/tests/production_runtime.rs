use bearnet_server::{ServerConfig, ServerRuntimeReloader};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tempdir() -> std::io::Result<Directory> {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "bearnet-server-production-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&path)?;
    Ok(Directory(path))
}

fn write_config(directory: &Path, runtime: &Path, relay: &str) -> std::path::PathBuf {
    let path = directory.join("server.toml");
    fs::write(
        &path,
        format!(
            "version = 1\nlisten_addr = \"0.0.0.0:51820\"\nrelay_listen_addr = \"{relay}\"\nruntime_path = \"{}\"\ntun_name = \"bearnet0\"\n[server]\nidentity_private_key = \"{}\"\n[control]\nendpoint = \"http://127.0.0.1:9443\"\nservice_token = \"test-only-service-token\"\n",
            runtime.display(),
            "11".repeat(32),
        ),
    )
    .unwrap();
    path
}

#[test]
fn production_config_accepts_runtime_and_separate_loopback_relay() {
    let directory = tempdir().unwrap();
    let runtime = directory.path().join("runtime.json");
    let config = write_config(directory.path(), &runtime, "127.0.0.1:51821");

    let loaded = ServerConfig::load(config).unwrap();

    assert_eq!(
        loaded.relay_listen_addr,
        Some("127.0.0.1:51821".parse().unwrap())
    );
    assert_eq!(loaded.runtime_path, Some(runtime));
}

#[test]
fn production_config_rejects_non_loopback_or_zero_relay() {
    for relay in ["0.0.0.0:51821", "192.0.2.1:51821", "127.0.0.1:0"] {
        let directory = tempdir().unwrap();
        let runtime = directory.path().join("runtime.json");
        let config = write_config(directory.path(), &runtime, relay);
        assert!(ServerConfig::load(config).is_err(), "accepted {relay}");
    }
}

#[tokio::test]
async fn runtime_loader_accepts_real_empty_revision_zero_and_rejects_bad_snapshots() {
    let directory = tempdir().unwrap();
    let runtime = directory.path().join("runtime.json");
    fs::write(&runtime, br#"{"revision":0,"profiles":[]}"#).unwrap();

    let (revision, public) = ServerRuntimeReloader::load(&runtime).await.unwrap();
    assert_eq!(revision, 0);
    assert!(public.is_empty());

    fs::write(&runtime, br#"{"revision":0,"profiles":"invented"}"#).unwrap();
    assert!(ServerRuntimeReloader::load(&runtime).await.is_err());
    fs::remove_file(&runtime).unwrap();
    assert!(ServerRuntimeReloader::load(&runtime).await.is_err());
}

#[tokio::test]
async fn startup_replaces_static_registry_with_the_control_runtime_snapshot() {
    let directory = tempdir().unwrap();
    let runtime = directory.path().join("runtime.json");
    fs::write(
        &runtime,
        format!(
            "{{\"revision\":7,\"profiles\":[{{\"id\":\"00112233-4455-6677-8899-aabbccddeeff\",\"user_id\":\"ffeeddcc-bbaa-9988-7766-554433221100\",\"public_key\":\"{}\",\"credential_hash\":\"{}\",\"tunnel_ips\":[\"10.10.0.2\",\"fd00:10::2\"],\"expires_at\":null,\"quota_bytes\":null,\"used_bytes\":0,\"max_sessions\":1,\"padding\":null}}]}}",
            "22".repeat(32),
            "33".repeat(32),
        ),
    )
    .unwrap();
    let config_path = write_config(directory.path(), &runtime, "127.0.0.1:51821");
    let mut config = ServerConfig::load(config_path).unwrap();

    config.load_runtime_snapshot().await.unwrap();

    assert_eq!(config.profile_count(), 1);
    let profile_id = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    assert!(config
        .profile(bearnet_protocol::ProfileId(profile_id))
        .is_some());
}
