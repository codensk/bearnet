use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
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
