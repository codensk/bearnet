use bearnet_control::{
    ControlDb, HttpsProfileConfig, NewUser, ProfileService, ProfileServiceConfig,
    ProfileTransportMode,
};
use bearnet_protocol::{IdentityKeyPair, PaddingPolicy};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use uuid::Uuid;

static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let sequence = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bearnet-cli-config-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn generated_key() -> String {
    hex::encode([Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat())
}

fn profile(endpoint: &str, mtu: u32, private_key: &str) -> String {
    json!({
        "format_version": 1,
        "profile_id": Uuid::new_v4(),
        "identity_private_key": private_key,
        "server_public_key": generated_key(),
        "udp_endpoint": endpoint,
        "tunnel_ips": ["10.10.0.2", "fd00:10::2"],
        "mtu": mtu,
    })
    .to_string()
}

fn https_profile(private_key: &str, credential: &str) -> String {
    let mut profile: Value =
        serde_json::from_str(&profile("10.100.0.2:51820", 1280, private_key)).unwrap();
    profile["https_endpoint"] = json!("https://10.100.0.2:443");
    profile["websocket_path"] = json!("/private-relay-marker");
    profile["https_credential"] = json!(credential);
    profile["certificate_sha256"] = json!(hex::encode([0x42; 32]));
    profile.to_string()
}

fn run_cli(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bearnet-cli"))
        .args(arguments)
        .output()
        .unwrap()
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_redacted_failure(output: &Output, private_key: &str, expected: &str) {
    let text = output_text(output);
    assert!(!output.status.success(), "unexpected success: {text}");
    assert!(text.contains(expected), "missing {expected:?}: {text}");
    assert!(!text.contains(private_key), "private key leaked: {text}");
}

#[test]
fn missing_profile_fails_without_leaking_key_material() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let missing = directory.path().join("missing.bearnet");
    let output = run_cli(&[
        "connect",
        "--profile",
        missing.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "cannot read profile");
}

#[test]
fn unreadable_profile_fails_without_leaking_key_material() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let unreadable = directory.path().join("directory.bearnet");
    fs::create_dir(&unreadable).unwrap();
    let output = run_cli(&[
        "connect",
        "--profile",
        unreadable.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "cannot read profile");
}

#[test]
fn invalid_endpoint_is_rejected_and_redacted() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let path = directory.write(
        "invalid-endpoint.bearnet",
        &profile("not a socket address", 1280, &private_key),
    );
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "UDP endpoint");
}

#[test]
fn invalid_mtu_is_rejected_and_redacted() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let path = directory.write(
        "invalid-mtu.bearnet",
        &profile("127.0.0.1:51820", 1279, &private_key),
    );
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "MTU");
}

#[test]
fn unsupported_profile_version_is_rejected_and_redacted() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let mut profile: Value =
        serde_json::from_str(&profile("127.0.0.1:51820", 1280, &private_key)).unwrap();
    profile["format_version"] = json!(2);
    let path = directory.write("version.bearnet", &profile.to_string());
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "profile version");
}

#[test]
fn unknown_profile_fields_are_rejected_and_redacted() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let mut profile: Value =
        serde_json::from_str(&profile("127.0.0.1:51820", 1280, &private_key)).unwrap();
    profile["unexpected"] = json!(private_key);
    let path = directory.write("unknown-field.bearnet", &profile.to_string());
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "bn-test0",
    ]);

    assert_redacted_failure(&output, &private_key, "profile JSON");
}

#[test]
fn transport_modes_accept_compatible_profiles_without_leaking_secrets() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let credential = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let https = directory.write("https.bearnet", &https_profile(&private_key, credential));
    let udp = directory.write(
        "udp.bearnet",
        &profile("10.100.0.2:51820", 1280, &private_key),
    );

    for (mode, path) in [("https-only", &https), ("auto", &https), ("udp-only", &udp)] {
        let output = run_cli(&[
            "connect",
            "--profile",
            path.to_str().unwrap(),
            "--tun",
            "invalid/name",
            "--mode",
            mode,
        ]);
        let text = output_text(&output);
        assert!(!output.status.success(), "unexpected success: {text}");
        assert!(
            text.contains("cannot open TUN device"),
            "{mode} did not accept its profile: {text}"
        );
        assert!(!text.contains(&private_key), "private key leaked: {text}");
        assert!(!text.contains(credential), "credential leaked: {text}");
        assert!(
            !text.contains("private-relay-marker"),
            "private path leaked: {text}"
        );
    }
}

#[test]
fn real_issued_profile_with_additive_fields_imports_through_the_cli() {
    let directory = TestDir::new();
    let db = Arc::new(ControlDb::open(directory.path().join("control.db")).unwrap());
    db.migrate().unwrap();
    let user = db
        .create_user(NewUser {
            name: "CLI import".to_owned(),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            quota_bytes: None,
            max_sessions: 1,
        })
        .unwrap();
    let mut config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x73; 32])
            .unwrap()
            .public_key(),
        "192.0.2.30:51820",
        directory.path().join("runtime.json"),
    );
    config.https = Some(HttpsProfileConfig {
        endpoint: "https://vpn.example:443".to_owned(),
        websocket_path: "/issued-private-relay-marker".to_owned(),
        certificate_sha256: Some([0x42; 32]),
    });
    config.transport_mode = ProfileTransportMode::HttpsOnly;
    config.padding = PaddingPolicy::Randomized { max_padding: 32 };
    config.mtu = 1_400;
    let service = ProfileService::new(db, config).unwrap();
    let issued = service.create(user.id).unwrap();
    let json: Value = serde_json::from_str(issued.download.contents.as_str()).unwrap();
    let private_key = json["identity_private_key"].as_str().unwrap().to_owned();
    let credential = json["https_credential"].as_str().unwrap().to_owned();
    assert_eq!(json["transport_mode"], "https-only");
    assert_eq!(json["padding"], 32);
    assert!(json["expires_at"].as_str().is_some());
    let path = directory.write("issued.bearnet", issued.download.contents.as_str());

    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "invalid/name",
    ]);

    let text = output_text(&output);
    assert!(!output.status.success(), "unexpected success: {text}");
    assert!(
        text.contains("cannot open TUN device"),
        "issued profile was not accepted: {text}"
    );
    assert!(!text.contains(&private_key), "private key leaked: {text}");
    assert!(!text.contains(&credential), "credential leaked: {text}");
    assert!(!text.contains("issued-private-relay-marker"));
}

#[test]
fn expired_profile_is_rejected_before_tun_access_without_leaks() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let credential = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let mut profile: Value =
        serde_json::from_str(&https_profile(&private_key, credential)).unwrap();
    profile["expires_at"] = json!("2000-01-01T00:00:00Z");
    let path = directory.write("expired.bearnet", &profile.to_string());

    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "invalid/name",
    ]);

    assert_redacted_failure(&output, &private_key, "profile has expired");
    assert!(!output_text(&output).contains(credential));
}

#[test]
fn invalid_additive_fields_are_rejected_without_leaks() {
    let directory = TestDir::new();
    for (name, field, value, expected) in [
        ("padding", "padding", json!(1_025), "padding"),
        (
            "transport",
            "transport_mode",
            json!("tcp-only"),
            "profile JSON",
        ),
        ("expiry", "expires_at", json!("not-a-time"), "profile JSON"),
    ] {
        let private_key = generated_key();
        let mut profile: Value =
            serde_json::from_str(&profile("127.0.0.1:51820", 1280, &private_key)).unwrap();
        profile[field] = value;
        let path = directory.write(&format!("invalid-{name}.bearnet"), &profile.to_string());
        let output = run_cli(&[
            "connect",
            "--profile",
            path.to_str().unwrap(),
            "--tun",
            "invalid/name",
        ]);
        assert_redacted_failure(&output, &private_key, expected);
    }
}

#[test]
fn invalid_identity_and_server_keys_are_rejected_without_leaks() {
    let directory = TestDir::new();
    let short_private = hex::encode([0x11; 31]);
    let cases = [
        (
            "identity",
            short_private.clone(),
            generated_key(),
            "identity",
        ),
        (
            "server-key",
            generated_key(),
            "not-a-key".to_owned(),
            "server public key",
        ),
    ];
    for (name, private_key, server_key, expected) in cases {
        let mut profile: Value =
            serde_json::from_str(&profile("127.0.0.1:51820", 1280, &private_key)).unwrap();
        profile["server_public_key"] = json!(server_key);
        let path = directory.write(&format!("invalid-{name}.bearnet"), &profile.to_string());
        let output = run_cli(&[
            "connect",
            "--profile",
            path.to_str().unwrap(),
            "--tun",
            "invalid/name",
        ]);
        assert_redacted_failure(&output, &private_key, expected);
        assert!(!output_text(&output).contains(&short_private));
    }
}

#[test]
fn zero_port_udp_endpoint_is_rejected() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let path = directory.write(
        "zero-port.bearnet",
        &profile("127.0.0.1:0", 1280, &private_key),
    );
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "invalid/name",
    ]);
    assert_redacted_failure(&output, &private_key, "UDP endpoint");
}

#[test]
fn https_mode_rejects_invalid_credentials_without_leaking_material() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let credential = "invalid-bearer-material-that-must-not-be-logged";
    let path = directory.write(
        "invalid-https.bearnet",
        &https_profile(&private_key, credential),
    );
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "invalid/name",
        "--mode",
        "https-only",
    ]);

    assert_redacted_failure(&output, &private_key, "HTTPS credential");
    let text = output_text(&output);
    assert!(!text.contains(credential), "credential leaked: {text}");
    assert!(
        !text.contains("private-relay-marker"),
        "private path leaked: {text}"
    );
}

#[test]
fn auto_mode_requires_complete_https_settings_without_leaking_material() {
    let directory = TestDir::new();
    let private_key = generated_key();
    let path = directory.write(
        "incomplete-https.bearnet",
        &profile("10.100.0.2:51820", 1280, &private_key),
    );
    let output = run_cli(&[
        "connect",
        "--profile",
        path.to_str().unwrap(),
        "--tun",
        "invalid/name",
        "--mode",
        "auto",
    ]);

    assert_redacted_failure(&output, &private_key, "HTTPS settings are incomplete");
}

fn run_netns(body: &str, private_key: &str) -> Output {
    let library = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/e2e/lib/netns.sh");
    Command::new("bash")
        .arg("-c")
        .arg("source \"$NETNS_LIBRARY\"; eval \"$NETNS_TEST\"")
        .env("NETNS_LIBRARY", library)
        .env("NETNS_TEST", body)
        .env("BEARNET_TEST_PRIVATE_KEY", private_key)
        .output()
        .unwrap()
}

#[test]
fn namespace_preflight_rejects_missing_root() {
    let private_key = generated_key();
    let output = run_netns("require_root 1000", &private_key);

    assert_redacted_failure(&output, &private_key, "root privileges");
}

#[test]
fn namespace_preflight_rejects_missing_capabilities() {
    let private_key = generated_key();
    let output = run_netns("require_capabilities 0", &private_key);

    assert_redacted_failure(&output, &private_key, "CAP_NET_ADMIN");
}

#[test]
fn namespace_preflight_rejects_an_occupied_tun_name() {
    let directory = TestDir::new();
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let ip = bin.join("ip");
    fs::write(&ip, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&ip).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&ip, permissions).unwrap();
    }
    let private_key = generated_key();
    let path = std::env::var("PATH").unwrap();
    let output = Command::new("bash")
        .arg("-c")
        .arg("source \"$NETNS_LIBRARY\"; ensure_tun_name_available bn-test0 bn-client")
        .env(
            "NETNS_LIBRARY",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/e2e/lib/netns.sh"),
        )
        .env("PATH", format!("{}:{path}", bin.display()))
        .env("BEARNET_TEST_PRIVATE_KEY", &private_key)
        .output()
        .unwrap();

    assert_redacted_failure(&output, &private_key, "already exists");
}

#[test]
fn namespace_preflight_rejects_ipv6_disabled_hosts() {
    let directory = TestDir::new();
    let disabled = directory.write("disable_ipv6", "1\n");
    let private_key = generated_key();
    let output = Command::new("bash")
        .arg("-c")
        .arg("source \"$NETNS_LIBRARY\"; require_ipv6_enabled \"$IPV6_DISABLE_FILE\"")
        .env(
            "NETNS_LIBRARY",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/e2e/lib/netns.sh"),
        )
        .env("IPV6_DISABLE_FILE", disabled)
        .env("BEARNET_TEST_PRIVATE_KEY", &private_key)
        .output()
        .unwrap();

    assert_redacted_failure(&output, &private_key, "IPv6 is disabled");
}

#[cfg(test)]
mod cancellation_tests {
    use bearnet_cli::{drive_tunnel, TunnelClient, TunnelDevice};
    use bearnet_client_core::ClientError;
    use std::{
        future::{pending, Future},
        io,
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        sync::{mpsc, Mutex},
        time::{sleep, timeout},
    };

    struct FakeDevice {
        read: Mutex<Option<Vec<u8>>>,
        written: Mutex<Vec<Vec<u8>>>,
        block_write: bool,
    }

    impl FakeDevice {
        fn new(read: Option<Vec<u8>>, block_write: bool) -> Self {
            Self {
                read: Mutex::new(read),
                written: Mutex::new(Vec::new()),
                block_write,
            }
        }
    }

    #[allow(clippy::manual_async_fn)]
    impl TunnelDevice for FakeDevice {
        fn read_packet<'a>(
            &'a self,
            buffer: &'a mut [u8],
        ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
            async move {
                if let Some(packet) = self.read.lock().await.take() {
                    buffer[..packet.len()].copy_from_slice(&packet);
                    return Ok(packet.len());
                }
                pending().await
            }
        }

        fn write_packet<'a>(
            &'a self,
            packet: &'a [u8],
        ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
            async move {
                if self.block_write {
                    pending().await
                } else {
                    self.written.lock().await.push(packet.to_vec());
                    Ok(packet.len())
                }
            }
        }
    }

    struct FakeClient {
        incoming: mpsc::Receiver<Vec<u8>>,
        attempts: Arc<Mutex<Vec<Vec<u8>>>>,
        received: Arc<Mutex<Vec<Vec<u8>>>>,
        backpressure: bool,
    }

    #[allow(clippy::manual_async_fn)]
    impl TunnelClient for FakeClient {
        fn send_ip<'a>(
            &'a mut self,
            packet: &'a [u8],
        ) -> impl Future<Output = Result<(), ClientError>> + Send + 'a {
            async move {
                self.attempts.lock().await.push(packet.to_vec());
                if self.backpressure {
                    Err(ClientError::Backpressure)
                } else {
                    Ok(())
                }
            }
        }

        fn recv_ip(&mut self) -> impl Future<Output = Result<Vec<u8>, ClientError>> + Send + '_ {
            async move {
                match self.incoming.recv().await {
                    Some(packet) => {
                        self.received.lock().await.push(packet.clone());
                        Ok(packet)
                    }
                    None => pending().await,
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn backpressure_retains_packet_and_allows_inbound_and_shutdown() {
        let outbound = vec![0x45, 1, 2, 3];
        let inbound = vec![0x60, 4, 5, 6];
        let (incoming_tx, incoming) = mpsc::channel(2);
        incoming_tx.send(inbound.clone()).await.unwrap();
        let device = FakeDevice::new(Some(outbound.clone()), false);
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let mut client = FakeClient {
            incoming,
            attempts: Arc::clone(&attempts),
            received: Arc::new(Mutex::new(Vec::new())),
            backpressure: true,
        };

        timeout(
            Duration::from_secs(1),
            drive_tunnel(&device, &mut client, async {
                sleep(Duration::from_millis(100)).await;
            }),
        )
        .await
        .expect("backpressure prevented cancellable shutdown")
        .unwrap();

        assert_eq!(*device.written.lock().await, vec![inbound]);
        let attempts = attempts.lock().await;
        assert!(!attempts.is_empty());
        assert!(attempts.iter().all(|packet| packet == &outbound));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn non_writable_tun_does_not_delay_shutdown() {
        let (incoming_tx, incoming) = mpsc::channel(1);
        incoming_tx.send(vec![0x60, 7, 8, 9]).await.unwrap();
        let device = FakeDevice::new(None, true);
        let mut client = FakeClient {
            incoming,
            attempts: Arc::new(Mutex::new(Vec::new())),
            received: Arc::new(Mutex::new(Vec::new())),
            backpressure: false,
        };

        timeout(
            Duration::from_secs(1),
            drive_tunnel(&device, &mut client, async {
                sleep(Duration::from_millis(50)).await;
            }),
        )
        .await
        .expect("non-writable TUN prevented shutdown")
        .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_tun_write_still_receives_a_second_inbound_packet() {
        let first = vec![0x60, 1, 1, 1];
        let second = vec![0x60, 2, 2, 2];
        let (incoming_tx, incoming) = mpsc::channel(2);
        incoming_tx.send(first.clone()).await.unwrap();
        incoming_tx.send(second.clone()).await.unwrap();
        let device = FakeDevice::new(None, true);
        let received = Arc::new(Mutex::new(Vec::new()));
        let mut client = FakeClient {
            incoming,
            attempts: Arc::new(Mutex::new(Vec::new())),
            received: Arc::clone(&received),
            backpressure: false,
        };

        timeout(
            Duration::from_secs(1),
            drive_tunnel(&device, &mut client, async {
                sleep(Duration::from_millis(100)).await;
            }),
        )
        .await
        .expect("blocked TUN write prevented shutdown")
        .unwrap();

        assert_eq!(*received.lock().await, vec![first, second]);
        assert!(device.written.lock().await.is_empty());
    }
}
