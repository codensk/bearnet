use crate::settings::{active_settings, pending_settings, AvailablePorts};
use crate::{
    ControlConfig, ControlDb, Error, MaintenanceOperationKind, MaintenanceSettingsHelper, Result,
    RuntimeSnapshot, SettingsInput, ValidatedSettings,
};
use bearnet_gateway::GatewayConfig;
use bearnet_server::ServerConfig;
use serde::Serialize;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use url::Url;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct SettingsRenderer {
    config_path: PathBuf,
    caddy_program: PathBuf,
    systemctl: PathBuf,
    state_root: PathBuf,
}

impl SettingsRenderer {
    pub fn production() -> Self {
        Self {
            config_path: PathBuf::from("/etc/bearnet/control.toml"),
            caddy_program: PathBuf::from("/opt/bearnet/libexec/bearnet-caddy-apply"),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
            state_root: PathBuf::from("/var/lib/bearnet/settings"),
        }
    }

    pub fn new(
        config_path: PathBuf,
        caddy_program: PathBuf,
        systemctl: PathBuf,
        state_root: PathBuf,
    ) -> Self {
        Self {
            config_path,
            caddy_program,
            systemctl,
            state_root,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn render_install(&self) -> Result<()> {
        require_root()?;
        let config = self.load_static_config()?;
        let settings = ValidatedSettings::validate(config.settings.clone(), None, &AvailablePorts)?;
        self.render_without_restart(config, settings)
    }

    pub fn render_restored(&self) -> Result<()> {
        require_root()?;
        let mut config = self.load_static_config()?;
        // Read-only access avoids creating root-owned WAL or SHM files before Control starts.
        let connection = rusqlite::Connection::open_with_flags(
            &config.database_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        if let Some(active) = active_settings(&connection)? {
            config.settings = settings_input(&active.settings);
        }
        let settings = ValidatedSettings::validate(config.settings.clone(), None, &AvailablePorts)?;
        self.render_without_restart(config, settings)
    }

    fn render_without_restart(
        &self,
        config: ControlConfig,
        settings: ValidatedSettings,
    ) -> Result<()> {
        let id = Uuid::new_v4();
        let transaction = self.create_transaction(id)?;
        let result = self.render_transaction(&transaction, config, settings, false);
        if result.is_err() {
            let activated = transaction.join("activation-started").exists();
            self.restore_transaction(&transaction, activated)?;
        } else {
            fs::remove_dir_all(&transaction).map_err(|_| Error::SettingsRender)?;
        }
        result
    }

    pub fn apply_pending(&self, operation_id: Uuid) -> Result<()> {
        require_root()?;
        let config = self.load_static_config()?;
        let db = ControlDb::open(&config.database_path)?;
        let connection = db.lock_connection()?;
        let Some((revision, settings)) = pending_settings(&connection)? else {
            return Err(Error::SettingsRender);
        };
        if active_settings(&connection)?.is_none() {
            return Err(Error::SettingsRender);
        }
        drop(connection);
        let expected = MaintenanceSettingsHelper::operation_id(
            revision,
            MaintenanceOperationKind::ApplyUpdate,
        );
        if operation_id != expected {
            return Err(Error::SettingsRender);
        }
        let transaction = self.create_transaction(operation_id)?;
        let result = self.render_transaction(&transaction, config, settings, true);
        if result.is_err() {
            let activated = transaction.join("activation-started").exists();
            self.restore_transaction(&transaction, activated)?;
            return Err(Error::SettingsRender);
        }
        self.cleanup_other_transactions(operation_id);
        Ok(())
    }

    pub fn rollback_pending(&self, operation_id: Uuid) -> Result<()> {
        require_root()?;
        let config = self.load_static_config()?;
        let db = ControlDb::open(&config.database_path)?;
        let connection = db.lock_connection()?;
        let Some((revision, _)) = pending_settings(&connection)? else {
            return Err(Error::SettingsRender);
        };
        drop(connection);
        let expected =
            MaintenanceSettingsHelper::operation_id(revision, MaintenanceOperationKind::Rollback);
        if operation_id != expected {
            return Err(Error::SettingsRender);
        }
        let apply_id = MaintenanceSettingsHelper::operation_id(
            revision,
            MaintenanceOperationKind::ApplyUpdate,
        );
        let transaction = self.state_root.join(apply_id.to_string());
        if !transaction.exists() {
            return Ok(());
        }
        self.restore_transaction(&transaction, true)
    }

    fn load_static_config(&self) -> Result<ControlConfig> {
        let metadata =
            fs::symlink_metadata(&self.config_path).map_err(|_| Error::InvalidControlConfig)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(Error::InvalidControlConfig);
        }
        ControlConfig::load(&self.config_path)
    }

    fn create_transaction(&self, id: Uuid) -> Result<PathBuf> {
        create_private_directory(&self.state_root)?;
        let transaction = self.state_root.join(id.to_string());
        if transaction.exists() {
            return Err(Error::SettingsRender);
        }
        create_private_directory(&transaction)?;
        Ok(transaction)
    }

    fn render_transaction(
        &self,
        transaction: &Path,
        mut config: ControlConfig,
        settings: ValidatedSettings,
        restart: bool,
    ) -> Result<()> {
        let candidate = transaction.join("candidate");
        create_private_directory(&candidate)?;
        let snapshot = RuntimeSnapshot::load(&config.runtime_path)?;
        let self_signed = settings.domain.parse::<IpAddr>().is_ok();
        let caddy_path = required_path(&config.caddy_config_path, "caddy_config_path")?;
        let certificate_path = caddy_path
            .parent()
            .ok_or(Error::SettingsRender)?
            .join("bearnet-self-signed.pem");
        let private_key_path = caddy_path
            .parent()
            .ok_or(Error::SettingsRender)?
            .join("bearnet-self-signed.key");
        let pin = self
            .render_caddy(
                &candidate,
                &certificate_path,
                &private_key_path,
                &settings,
                config.public_addresses.as_slice(),
                self_signed,
                restart,
            )
            .inspect_err(|_| eprintln!("BearNet could not render the Caddy candidate."))?;
        config.certificate_sha256 = if self_signed { Some(pin) } else { None };
        config.settings = settings_input(&settings);

        let server_path = required_path(&config.server_config_path, "server_config_path")?;
        let gateway_path = required_path(&config.gateway_config_path, "gateway_config_path")?;
        let files = file_specs(
            &self.config_path,
            &server_path,
            &gateway_path,
            &caddy_path,
            (&certificate_path, &private_key_path),
            &candidate,
            self_signed,
        );
        self.backup_working_files(transaction, &files)
            .inspect_err(|_| eprintln!("BearNet could not back up the active configuration."))?;
        self.render_configs(&candidate, &config, &settings, &snapshot, self_signed)
            .inspect_err(|_| eprintln!("BearNet could not render the candidate configuration."))?;
        validate_configs(&candidate, &config.runtime_path).inspect_err(|_| {
            eprintln!("BearNet could not validate the candidate configuration.")
        })?;
        fs::write(transaction.join("activation-started"), b"")
            .map_err(|_| Error::SettingsRender)?;
        sync_directory(transaction)?;
        self.activate_files(&files).inspect_err(|_| {
            eprintln!("BearNet could not activate the candidate configuration.")
        })?;
        fs::write(transaction.join("activated"), b"").map_err(|_| Error::SettingsRender)?;
        sync_directory(transaction)?;
        if restart {
            self.restart_dependents()?;
        }
        Ok(())
    }

    fn render_configs(
        &self,
        candidate: &Path,
        config: &ControlConfig,
        settings: &ValidatedSettings,
        snapshot: &RuntimeSnapshot,
        self_signed: bool,
    ) -> Result<()> {
        let server = ServerDocument {
            version: 1,
            listen_addr: settings.direct_udp_listen,
            relay_listen_addr: Some(settings.relay_listen),
            runtime_path: &config.runtime_path,
            tun_name: "bearnet0",
            queue_capacity: 256,
            shard_count: 4,
            cookie_policy: "require-cookie",
            server: ServerIdentity {
                identity_private_key: &config.server_identity_private_key,
            },
            control: ServerControl {
                endpoint: format!("http://127.0.0.1:{}", settings.admin_port),
                service_token: &config.service_token,
            },
            profiles: server_profiles(snapshot),
        };
        let gateway = GatewayDocument {
            version: 1,
            listen: settings.gateway_listen,
            websocket_path: &settings.websocket_path,
            decoy_upstream: &settings.decoy_url,
            tunnel_upstream: settings.gateway_upstream,
            runtime_path: &config.runtime_path,
            max_frame_bytes: bearnet_gateway::MAX_FRAME_BYTES,
        };
        let control = toml::to_string(config).map_err(|_| Error::SettingsRender)?;
        let server = toml::to_string(&server).map_err(|_| Error::SettingsRender)?;
        let gateway = toml::to_string(&gateway).map_err(|_| Error::SettingsRender)?;
        write_atomic(
            &candidate.join("control.toml"),
            control.as_bytes(),
            "bearnet-control",
            0o640,
        )?;
        write_atomic(
            &candidate.join("server.toml"),
            server.as_bytes(),
            "bearnet-server",
            0o640,
        )?;
        write_atomic(
            &candidate.join("gateway.toml"),
            gateway.as_bytes(),
            "bearnet-gateway",
            0o640,
        )?;
        if self_signed {
            for name in ["bearnet-self-signed.pem", "bearnet-self-signed.key"] {
                let path = candidate.join(name);
                if !path.is_file() {
                    return Err(Error::SettingsRender);
                }
            }
        }
        let caddy_path = required_path(&config.caddy_config_path, "caddy_config_path")?;
        let working_directory = caddy_path.parent().ok_or(Error::SettingsRender)?;
        let caddy = fs::read_to_string(candidate.join("Caddyfile"))
            .map_err(|_| Error::SettingsRender)?
            .replace(
                candidate.to_string_lossy().as_ref(),
                working_directory.to_string_lossy().as_ref(),
            );
        write_atomic(
            &candidate.join("Caddyfile"),
            caddy.as_bytes(),
            "caddy",
            0o640,
        )?;
        for (source, group) in [
            ("caddy/decoy.snippet", "caddy"),
            ("caddy/admin.snippet", "caddy"),
        ] {
            let path = candidate.join(source);
            let metadata = fs::metadata(&path).map_err(|_| Error::SettingsRender)?;
            if !metadata.is_file() || metadata.len() > 64 * 1024 {
                return Err(Error::SettingsRender);
            }
            let bytes = fs::read(&path).map_err(|_| Error::SettingsRender)?;
            write_atomic(&path, &bytes, group, 0o640)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn render_caddy(
        &self,
        candidate: &Path,
        certificate_path: &Path,
        private_key_path: &Path,
        settings: &ValidatedSettings,
        public_addresses: &[IpAddr],
        self_signed: bool,
        restart: bool,
    ) -> Result<String> {
        let vpn = Url::parse(&settings.vpn_url).map_err(|_| Error::SettingsRender)?;
        let https_port = vpn.port_or_known_default().ok_or(Error::SettingsRender)?;
        let bind_addresses = if public_addresses.is_empty() {
            if settings.direct_udp_listen.is_ipv4() {
                "0.0.0.0".to_owned()
            } else {
                "::".to_owned()
            }
        } else {
            public_addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let output = Command::new(&self.caddy_program)
            .arg(candidate.join("Caddyfile"))
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", "/root")
            .env("XDG_DATA_HOME", "/var/lib")
            .env("XDG_CONFIG_HOME", "/var/lib")
            // During install or restore, the service acquires its certificate
            // after activation, while the installer verifies TLS before commit.
            .env(
                "BEARNET_VALIDATE_CADDY_ONLY",
                if restart { "0" } else { "1" },
            )
            .env(
                "BEARNET_DOMAIN",
                if self_signed { "" } else { &settings.domain },
            )
            .env("BEARNET_HTTPS_PORT", https_port.to_string())
            .env("BEARNET_ADMIN_HTTPS_PORT", settings.admin_port.to_string())
            .env("BEARNET_ADMIN_PORT", settings.admin_port.to_string())
            .env(
                "BEARNET_GATEWAY_ADDR",
                format!("http://{}", settings.gateway_listen),
            )
            .env("BEARNET_WEBSOCKET_PATH", &settings.websocket_path)
            .env("BEARNET_DECOY_URL", &settings.decoy_url)
            .env("BEARNET_BIND_ADDRESSES", bind_addresses)
            .env("BEARNET_CERTIFICATE_PATH", certificate_path)
            .env("BEARNET_PRIVATE_KEY_PATH", private_key_path)
            .env(
                "BEARNET_CERTIFICATE_OUTPUT",
                candidate.join("bearnet-self-signed.pem"),
            )
            .env(
                "BEARNET_PRIVATE_KEY_OUTPUT",
                candidate.join("bearnet-self-signed.key"),
            )
            .env("BEARNET_CERTIFICATE_SOURCE", certificate_path)
            .env("BEARNET_PRIVATE_KEY_SOURCE", private_key_path)
            .output()
            .map_err(|_| Error::SettingsRender)?;
        if !output.status.success() || output.stdout.len() > 4096 {
            return Err(Error::SettingsRender);
        }
        let text = String::from_utf8(output.stdout).map_err(|_| Error::SettingsRender)?;
        if !self_signed {
            return Ok(String::new());
        }
        let lines: Vec<_> = text.lines().collect();
        if lines.len() != 1 {
            return Err(Error::SettingsRender);
        }
        let pin = lines[0]
            .strip_prefix("BEARNET_CERTIFICATE_SHA256=")
            .ok_or(Error::SettingsRender)?;
        if pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::SettingsRender);
        }
        Ok(pin.to_owned())
    }

    fn backup_working_files(&self, transaction: &Path, files: &[WorkingFile]) -> Result<()> {
        let previous = transaction.join("previous");
        create_private_directory(&previous)?;
        for file in files {
            let backup = previous.join(file.key);
            match fs::symlink_metadata(&file.destination) {
                Ok(metadata) => {
                    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
                        return Err(Error::SettingsRender);
                    }
                    let bytes = fs::read(&file.destination).map_err(|_| Error::SettingsRender)?;
                    write_atomic_with_metadata(
                        &backup,
                        &bytes,
                        metadata.uid(),
                        metadata.gid(),
                        metadata.mode() & 0o777,
                    )?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::SettingsRender),
            }
        }
        sync_directory(&previous)?;
        fs::write(transaction.join("preserved-file-metadata"), b"")
            .map_err(|_| Error::SettingsRender)?;
        fs::write(transaction.join("backup-complete"), b"").map_err(|_| Error::SettingsRender)?;
        sync_directory(transaction)
    }

    fn activate_files(&self, files: &[WorkingFile]) -> Result<()> {
        for file in files {
            if matches!(file.key, "decoy-snippet" | "admin-snippet") {
                let parent = file.destination.parent().ok_or(Error::SettingsRender)?;
                prepare_caddy_snippet_directory(parent)?;
            }
            match fs::symlink_metadata(&file.candidate) {
                Ok(metadata) if metadata.is_file() && metadata.len() <= 1024 * 1024 => {
                    let bytes = fs::read(&file.candidate).map_err(|_| Error::SettingsRender)?;
                    write_atomic(&file.destination, &bytes, file.group, 0o640)?;
                }
                Ok(_) => return Err(Error::SettingsRender),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && !file.required => {}
                Err(_) => return Err(Error::SettingsRender),
            }
        }
        Ok(())
    }

    fn restore_transaction(&self, transaction: &Path, restart: bool) -> Result<()> {
        if !transaction.join("activation-started").exists() {
            return Ok(());
        }
        if !transaction.join("backup-complete").is_file() {
            return Err(Error::SettingsRender);
        }
        let config = self.load_static_config()?;
        let server_path = required_path(&config.server_config_path, "server_config_path")?;
        let gateway_path = required_path(&config.gateway_config_path, "gateway_config_path")?;
        let caddy_path = required_path(&config.caddy_config_path, "caddy_config_path")?;
        let directory = caddy_path.parent().ok_or(Error::SettingsRender)?;
        let files = file_specs(
            &self.config_path,
            &server_path,
            &gateway_path,
            &caddy_path,
            (
                &directory.join("bearnet-self-signed.pem"),
                &directory.join("bearnet-self-signed.key"),
            ),
            &transaction.join("candidate"),
            true,
        );
        let previous = transaction.join("previous");
        let preserved_metadata = transaction.join("preserved-file-metadata").is_file();
        for file in files {
            let backup = previous.join(file.key);
            if backup.is_file() {
                let bytes = fs::read(&backup).map_err(|_| Error::SettingsRender)?;
                if preserved_metadata {
                    let metadata = fs::metadata(&backup).map_err(|_| Error::SettingsRender)?;
                    write_atomic_with_metadata(
                        &file.destination,
                        &bytes,
                        metadata.uid(),
                        metadata.gid(),
                        metadata.mode() & 0o777,
                    )?;
                } else {
                    write_atomic(&file.destination, &bytes, file.group, 0o640)?;
                }
            } else if fs::symlink_metadata(&file.destination).is_ok() {
                fs::remove_file(&file.destination).map_err(|_| Error::SettingsRender)?;
            }
        }
        if restart {
            let state = Command::new(&self.systemctl)
                .args([
                    "show",
                    "--property=ActiveState",
                    "--value",
                    "bearnet-control.service",
                ])
                .env_clear()
                .output()
                .map_err(|_| Error::SettingsRender)?;
            if !state.status.success() {
                return Err(Error::SettingsRender);
            }
            // The dependent units wait for READY=1 while Control is recovering at startup.
            self.restart_services(state.stdout.strip_suffix(b"\n") == Some(b"activating"))?;
        }
        Ok(())
    }

    fn restart_dependents(&self) -> Result<()> {
        self.restart_services(false)
    }

    fn restart_services(&self, queue_dependents: bool) -> Result<()> {
        let mut dependents = Command::new(&self.systemctl);
        if queue_dependents {
            dependents.arg("--no-block");
        }
        let restart = dependents
            .args([
                "restart",
                "bearnet-server.service",
                "bearnet-gateway.service",
            ])
            .env_clear()
            .status()
            .map_err(|_| Error::SettingsRender)?;
        if !restart.success() {
            return Err(Error::SettingsRender);
        }
        let caddy_restart = Command::new(&self.systemctl)
            .args(["restart", "caddy.service"])
            .env_clear()
            .status()
            .map_err(|_| Error::SettingsRender)?;
        if !caddy_restart.success() {
            return Err(Error::SettingsRender);
        }
        Ok(())
    }

    fn cleanup_other_transactions(&self, current: Uuid) {
        let Ok(entries) = fs::read_dir(&self.state_root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if Uuid::parse_str(&name).is_ok()
                && name != current.to_string()
                && entry
                    .file_type()
                    .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

struct WorkingFile {
    key: &'static str,
    candidate: PathBuf,
    destination: PathBuf,
    group: &'static str,
    required: bool,
}

fn file_specs(
    control: &Path,
    server: &Path,
    gateway: &Path,
    caddy: &Path,
    (certificate, private_key): (&Path, &Path),
    candidate: &Path,
    self_signed: bool,
) -> Vec<WorkingFile> {
    vec![
        WorkingFile {
            key: "control",
            candidate: candidate.join("control.toml"),
            destination: control.to_path_buf(),
            group: "bearnet-control",
            required: true,
        },
        WorkingFile {
            key: "server",
            candidate: candidate.join("server.toml"),
            destination: server.to_path_buf(),
            group: "bearnet-server",
            required: true,
        },
        WorkingFile {
            key: "gateway",
            candidate: candidate.join("gateway.toml"),
            destination: gateway.to_path_buf(),
            group: "bearnet-gateway",
            required: true,
        },
        WorkingFile {
            key: "caddy",
            candidate: candidate.join("Caddyfile"),
            destination: caddy.to_path_buf(),
            group: "caddy",
            required: true,
        },
        WorkingFile {
            key: "decoy-snippet",
            candidate: candidate.join("caddy/decoy.snippet"),
            destination: caddy.parent().unwrap_or(caddy).join("caddy/decoy.snippet"),
            group: "caddy",
            required: true,
        },
        WorkingFile {
            key: "admin-snippet",
            candidate: candidate.join("caddy/admin.snippet"),
            destination: caddy.parent().unwrap_or(caddy).join("caddy/admin.snippet"),
            group: "caddy",
            required: true,
        },
        WorkingFile {
            key: "certificate",
            candidate: candidate.join("bearnet-self-signed.pem"),
            destination: certificate.to_path_buf(),
            group: "caddy",
            required: self_signed,
        },
        WorkingFile {
            key: "private-key",
            candidate: candidate.join("bearnet-self-signed.key"),
            destination: private_key.to_path_buf(),
            group: "caddy",
            required: self_signed,
        },
    ]
}

fn validate_configs(candidate: &Path, runtime: &Path) -> Result<()> {
    ServerConfig::load(candidate.join("server.toml")).map_err(|_| Error::SettingsRender)?;
    GatewayConfig::load(candidate.join("gateway.toml")).map_err(|_| Error::SettingsRender)?;
    RuntimeSnapshot::load(runtime)?;
    Ok(())
}

fn required_path(path: &Option<PathBuf>, _field: &'static str) -> Result<PathBuf> {
    path.as_ref()
        .filter(|path| path.is_absolute() && path.file_name().is_some())
        .cloned()
        .ok_or(Error::SettingsRender)
}

fn settings_input(settings: &ValidatedSettings) -> SettingsInput {
    SettingsInput {
        admin_port: u32::from(settings.admin_port),
        domain: settings.domain.clone(),
        panel_url: settings.panel_url.clone(),
        vpn_url: settings.vpn_url.clone(),
        decoy_url: settings.decoy_url.clone(),
        public_udp_endpoint: settings.public_udp_endpoint,
        direct_udp_listen: settings.direct_udp_listen,
        relay_listen: settings.relay_listen,
        gateway_listen: settings.gateway_listen,
        gateway_upstream: settings.gateway_upstream,
        dns_servers: settings.dns_servers.clone(),
        mtu: settings.mtu,
        retention_days: settings.retention_days,
        websocket_path: settings.websocket_path.clone(),
    }
}

fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        Ok(())
    } else {
        Err(Error::MaintenancePermission)
    }
}

fn group_id(name: &str) -> Result<u32> {
    let name = CString::new(name).map_err(|_| Error::SettingsRender)?;
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        return Err(Error::SettingsRender);
    }
    Ok(unsafe { (*group).gr_gid })
}

fn write_atomic(path: &Path, bytes: &[u8], group: &str, mode: u32) -> Result<()> {
    write_atomic_with_metadata(path, bytes, 0, group_id(group)?, mode)
}

fn write_atomic_with_metadata(
    path: &Path,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<()> {
    let parent = path.parent().ok_or(Error::SettingsRender)?;
    if !parent.is_dir() {
        create_private_directory(parent)?;
    }
    let name = path
        .file_name()
        .ok_or(Error::SettingsRender)?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| Error::SettingsRender)?;
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(Error::SettingsRender);
        }
        file.write_all(bytes).map_err(|_| Error::SettingsRender)?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|_| Error::SettingsRender)?;
        file.sync_all().map_err(|_| Error::SettingsRender)?;
        drop(file);
        fs::rename(&temporary, path).map_err(|_| Error::SettingsRender)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn prepare_caddy_snippet_directory(path: &Path) -> Result<()> {
    if !path.is_dir() {
        create_private_directory(path)?;
    }
    let directory = fs::File::open(path).map_err(|_| Error::SettingsRender)?;
    if unsafe { libc::fchown(directory.as_raw_fd(), 0, group_id("caddy")?) } != 0 {
        return Err(Error::SettingsRender);
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o750))
        .map_err(|_| Error::SettingsRender)?;
    directory.sync_all().map_err(|_| Error::SettingsRender)
}

fn create_private_directory(path: &Path) -> Result<()> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.is_dir() {
            return Err(Error::SettingsRender);
        }
    } else {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path).map_err(|_| Error::SettingsRender)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::SettingsRender)?;
    sync_directory(path)
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::SettingsRender)
}

#[derive(Serialize)]
struct ServerDocument<'a> {
    version: u32,
    listen_addr: std::net::SocketAddr,
    relay_listen_addr: Option<std::net::SocketAddr>,
    runtime_path: &'a Path,
    tun_name: &'a str,
    queue_capacity: usize,
    shard_count: usize,
    cookie_policy: &'a str,
    server: ServerIdentity<'a>,
    control: ServerControl<'a>,
    profiles: Vec<ServerProfile>,
}

#[derive(Serialize)]
struct ServerIdentity<'a> {
    identity_private_key: &'a str,
}

#[derive(Serialize)]
struct ServerControl<'a> {
    endpoint: String,
    service_token: &'a str,
}

#[derive(Serialize)]
pub(crate) struct ServerProfile {
    id: Uuid,
    public_key: String,
    tunnel_ips: Vec<IpAddr>,
}

pub(crate) fn server_profiles(snapshot: &RuntimeSnapshot) -> Vec<ServerProfile> {
    snapshot
        .profiles
        .iter()
        .map(|profile| ServerProfile {
            id: profile.id,
            public_key: profile.public_key.clone(),
            tunnel_ips: profile.tunnel_ips.clone(),
        })
        .collect()
}

#[derive(Serialize)]
struct GatewayDocument<'a> {
    version: u32,
    listen: std::net::SocketAddr,
    websocket_path: &'a str,
    decoy_upstream: &'a str,
    tunnel_upstream: std::net::SocketAddr,
    runtime_path: &'a Path,
    max_frame_bytes: usize,
}
