#![cfg(unix)]

use std::{
    fs,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_RUNTIME_BYTES: usize = 1024 * 1024;
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    config: PathBuf,
    runtime: PathBuf,
    address: String,
    _listener: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "bearnet-gateway-config-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = directory.join("gateway.toml");
        let runtime = directory.join("runtime.json");
        let fixture = Self {
            directory,
            config,
            runtime,
            address,
            _listener: listener,
        };
        fixture.write_config(&fixture.valid_config());
        fixture.write_runtime(br#"{"revision":0,"profiles":[]}"#);
        fixture
    }

    fn valid_config(&self) -> String {
        format!(
            "version = 1\nlisten = \"{}\"\nwebsocket_path = \"/private-relay\"\ndecoy_upstream = \"https://127.0.0.1:9/\"\ntunnel_upstream = \"127.0.0.1:51820\"\nruntime_path = \"{}\"\nmax_frame_bytes = 4096\n",
            self.address,
            self.runtime.display()
        )
    }

    fn write_config(&self, contents: &str) {
        write_private(&self.config, contents.as_bytes());
    }

    fn write_runtime(&self, contents: &[u8]) {
        write_private(&self.runtime, contents);
    }

    fn run(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bearnet-gateway"))
            .args(["run", "--config"])
            .arg(&self.config)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn write_private(path: &Path, contents: &[u8]) {
    fs::write(path, contents).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).unwrap();
}

fn assert_rejected(output: Output, category: &str) {
    assert!(
        !output.status.success(),
        "invalid input unexpectedly started"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(category),
        "expected a concise {category} error, got {stderr:?}"
    );
    assert!(stderr.len() <= 512, "error was not concise: {stderr:?}");
}

#[test]
fn rejects_unknown_missing_and_unsupported_configuration_fields() {
    let fixture = Fixture::new();
    let valid = fixture.valid_config();
    let required = [
        "version",
        "listen",
        "websocket_path",
        "decoy_upstream",
        "tunnel_upstream",
        "runtime_path",
    ];
    let mut cases = vec![
        valid.replace("version = 1", "version = 2"),
        format!("{valid}credential_hash = \"never-print-this-value\"\n"),
    ];
    cases.extend(required.iter().map(|field| {
        valid
            .lines()
            .filter(|line| !line.starts_with(&format!("{field} =")))
            .map(|line| format!("{line}\n"))
            .collect()
    }));

    for contents in cases {
        fixture.write_config(&contents);
        let output = fixture.run();
        assert!(!String::from_utf8_lossy(&output.stderr).contains("never-print-this-value"));
        assert_rejected(output, "configuration");
    }
}

#[test]
fn rejects_wrong_url_address_and_runtime_path_values() {
    let fixture = Fixture::new();
    let valid = fixture.valid_config();
    let replacements = [
        ("listen", "0.0.0.0:8443"),
        ("listen", "[::]:8443"),
        ("listen", "127.0.0.1:0"),
        ("listen", "not-an-address"),
        ("tunnel_upstream", "192.0.2.1:51820"),
        ("tunnel_upstream", "127.0.0.1:0"),
        ("decoy_upstream", "http://127.0.0.1:9/"),
        ("decoy_upstream", "https://"),
        (
            "decoy_upstream",
            "https://user:never-print-this-value@127.0.0.1:9/",
        ),
        ("runtime_path", ""),
    ];

    for (field, value) in replacements {
        let old = valid
            .lines()
            .find(|line| line.starts_with(&format!("{field} =")))
            .unwrap();
        let updated = valid.replace(old, &format!("{field} = \"{value}\""));
        fixture.write_config(&updated);
        let output = fixture.run();
        assert!(!String::from_utf8_lossy(&output.stderr).contains("never-print-this-value"));
        assert_rejected(output, "configuration");
    }
}

#[test]
fn rejects_invalid_websocket_paths_and_frame_limits() {
    let fixture = Fixture::new();
    let valid = fixture.valid_config();
    for path in ["", "relative", "/private?query=1", "/private#fragment"] {
        fixture.write_config(&valid.replace("\"/private-relay\"", &format!("\"{path}\"")));
        assert_rejected(fixture.run(), "configuration");
    }
    for limit in ["0", "65552", "-1"] {
        fixture.write_config(&valid.replace(
            "max_frame_bytes = 4096",
            &format!("max_frame_bytes = {limit}"),
        ));
        assert_rejected(fixture.run(), "configuration");
    }
}

#[test]
fn rejects_oversize_symlink_non_regular_and_unsafe_configuration_files() {
    let fixture = Fixture::new();
    let valid = fixture.valid_config();

    let mut oversized = valid.clone().into_bytes();
    oversized.resize(MAX_CONFIG_BYTES + 1, b' ');
    write_private(&fixture.config, &oversized);
    assert_rejected(fixture.run(), "configuration");

    fs::remove_file(&fixture.config).unwrap();
    fs::create_dir(&fixture.config).unwrap();
    assert_rejected(fixture.run(), "configuration");
    fs::remove_dir(&fixture.config).unwrap();

    let target = fixture.directory.join("target.toml");
    write_private(&target, valid.as_bytes());
    std::os::unix::fs::symlink(&target, &fixture.config).unwrap();
    assert_rejected(fixture.run(), "configuration");
    fs::remove_file(&fixture.config).unwrap();

    for mode in [0o660, 0o606] {
        write_private(&fixture.config, valid.as_bytes());
        let mut permissions = fs::metadata(&fixture.config).unwrap().permissions();
        permissions.set_mode(mode);
        fs::set_permissions(&fixture.config, permissions).unwrap();
        assert_rejected(fixture.run(), "configuration");
    }
}

#[test]
fn rejects_missing_malformed_oversize_symlink_and_non_regular_snapshots() {
    let fixture = Fixture::new();

    fs::remove_file(&fixture.runtime).unwrap();
    assert_rejected(fixture.run(), "runtime snapshot");

    fixture.write_runtime(br#"{"revision":0,"profiles":"not-an-array"}"#);
    assert_rejected(fixture.run(), "runtime snapshot");

    let mut oversized = br#"{"revision":0,"profiles":[]}"#.to_vec();
    oversized.resize(MAX_RUNTIME_BYTES + 1, b' ');
    fixture.write_runtime(&oversized);
    assert_rejected(fixture.run(), "runtime snapshot");

    fs::remove_file(&fixture.runtime).unwrap();
    fs::create_dir(&fixture.runtime).unwrap();
    assert_rejected(fixture.run(), "runtime snapshot");
    fs::remove_dir(&fixture.runtime).unwrap();

    let target = fixture.directory.join("actual-runtime.json");
    write_private(&target, br#"{"revision":0,"profiles":[]}"#);
    std::os::unix::fs::symlink(&target, &fixture.runtime).unwrap();
    assert_rejected(fixture.run(), "runtime snapshot");
}
