use bearnet_control::{
    http::AdminServices, production_router, spawn_schedulers, AdminAuthService, AuditService,
    AuthorizationService, BackupService, ControlConfig, ControlDb, Error, HttpsProfileConfig,
    MaintenanceJournal, MaintenanceService, MaintenanceSettingsHelper, MetricsService,
    ProfileService, ProfileServiceConfig, ProfileTransportMode, Result, SettingsRenderer,
    SettingsService, SystemPortChecker,
};
use bearnet_protocol::IdentityKeyPair;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let command = match control_command() {
        Some(command) => command,
        None => {
            eprintln!("usage: bearnet-control --config <control.toml>");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        ControlCommand::Serve(config) => run(config).await,
        ControlCommand::Maintenance(command, config) => command.run(&config),
        command => run_internal(command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-control: {error}");
            ExitCode::FAILURE
        }
    }
}

enum ControlCommand {
    Serve(PathBuf),
    RenderInstall,
    RenderRestored,
    Maintenance(bearnet_control::maintenance::LocalMaintenance, PathBuf),
    SettingsApply,
    SettingsRollback,
}

fn control_command() -> Option<ControlCommand> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    use bearnet_control::maintenance::LocalMaintenance;
    match arguments.as_slice() {
        [flag, path] if flag == "--config" => Some(ControlCommand::Serve(PathBuf::from(path))),
        [mode] if mode == "--render-install" => Some(ControlCommand::RenderInstall),
        [mode] if mode == "--render-restored" => Some(ControlCommand::RenderRestored),
        [mode, config] if mode == "--maintenance-migrate" => Some(ControlCommand::Maintenance(
            LocalMaintenance::Migrate,
            PathBuf::from(config),
        )),
        [mode, config] if mode == "--maintenance-info" => Some(ControlCommand::Maintenance(
            LocalMaintenance::Info,
            PathBuf::from(config),
        )),
        [mode, config] if mode == "--maintenance-bootstrap" => Some(ControlCommand::Maintenance(
            LocalMaintenance::Bootstrap,
            PathBuf::from(config),
        )),
        [mode, config] if mode == "--maintenance-recover-restore" => Some(
            ControlCommand::Maintenance(LocalMaintenance::RecoverRestore, PathBuf::from(config)),
        ),
        [mode, config] if mode == "--maintenance-backup" => Some(ControlCommand::Maintenance(
            LocalMaintenance::Backup,
            PathBuf::from(config),
        )),
        [mode, config, archive] if mode == "--maintenance-restore" => {
            Some(ControlCommand::Maintenance(
                LocalMaintenance::Restore(PathBuf::from(archive)),
                PathBuf::from(config),
            ))
        }
        [mode] if mode == "--settings-apply" => Some(ControlCommand::SettingsApply),
        [mode] if mode == "--settings-rollback" => Some(ControlCommand::SettingsRollback),
        _ => None,
    }
}

fn run_internal(command: ControlCommand) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::MaintenancePermission);
    }
    let renderer = SettingsRenderer::production();
    match command {
        ControlCommand::RenderInstall => renderer.render_install(),
        ControlCommand::RenderRestored => renderer.render_restored(),
        ControlCommand::SettingsApply => renderer.apply_pending(internal_operation_id()?),
        ControlCommand::SettingsRollback => renderer.rollback_pending(internal_operation_id()?),
        ControlCommand::Serve(_) | ControlCommand::Maintenance(_, _) => {
            Err(Error::InvalidControlConfig)
        }
    }
}

fn internal_operation_id() -> Result<uuid::Uuid> {
    std::env::var("BEARNET_OPERATION_ID")
        .ok()
        .and_then(|value| uuid::Uuid::parse_str(&value).ok())
        .ok_or(Error::MaintenanceProtocol)
}

async fn run(config_path: PathBuf) -> Result<()> {
    BackupService::recover_interrupted(&config_path)?;
    let config = ControlConfig::load(&config_path)?;
    prepare_parent(&config.database_path)?;
    prepare_parent(&config.runtime_path)?;
    let db = Arc::new(ControlDb::open(&config.database_path)?);
    db.migrate()?;
    MaintenanceJournal::new(Arc::clone(&db)).recover_interrupted()?;
    if config.maintenance_socket != Path::new("/run/bearnet/helper.sock") {
        return Err(Error::InvalidControlConfig);
    }
    let maintenance = MaintenanceService::production();
    let shutdown = CancellationToken::new();
    let settings = Arc::new(SettingsService::new_with_shutdown(
        Arc::clone(&db),
        config.settings.clone(),
        Arc::new(SystemPortChecker),
        Arc::new(MaintenanceSettingsHelper::new(
            Arc::clone(&db),
            maintenance.clone(),
        )),
        shutdown.clone(),
    )?);
    let active = settings.current()?;
    let identity_private = hex::decode(&config.server_identity_private_key)
        .map_err(|_| Error::InvalidControlConfig)?;
    let identity =
        IdentityKeyPair::from_private(identity_private).map_err(|_| Error::InvalidControlConfig)?;
    let mut profile_config = ProfileServiceConfig::new(
        identity.public_key(),
        active.settings.public_udp_endpoint.to_string(),
        config.runtime_path.clone(),
    );
    profile_config.https = Some(HttpsProfileConfig {
        endpoint: active.settings.vpn_url.clone(),
        websocket_path: active.settings.websocket_path.clone(),
        certificate_sha256: config.certificate_sha256()?,
    });
    profile_config.mtu = active.settings.mtu;
    profile_config.transport_mode = ProfileTransportMode::Auto;
    let profiles = Arc::new(ProfileService::new(Arc::clone(&db), profile_config)?);
    let auth = Arc::new(AdminAuthService::new(Arc::clone(&db))?);
    let metrics = Arc::new(MetricsService::new(Arc::clone(&db)));
    let authorization = Arc::new(AuthorizationService::new(Arc::clone(&db)));
    let backup = Arc::new(BackupService::new(
        Arc::clone(&db),
        Arc::clone(&auth),
        &config_path,
        &config,
        shutdown.clone(),
    )?);
    let admin = AdminServices {
        db: Arc::clone(&db),
        auth: Arc::clone(&auth),
        profiles,
        settings: Arc::clone(&settings),
        audit: Arc::new(AuditService::new(Arc::clone(&db))),
        maintenance: Arc::new(maintenance),
        backup,
    };
    let app = production_router(
        admin,
        Arc::clone(&metrics),
        authorization,
        config.service_token,
    );
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, active.settings.admin_port));
    let listener = TcpListener::bind(address)
        .await
        .map_err(Error::ControlServerIo)?;
    notify_systemd_ready(std::env::var_os("NOTIFY_SOCKET").as_deref())?;
    let handles = spawn_schedulers(metrics, settings, shutdown.clone());
    let server_shutdown = shutdown.clone();
    tracing::info!(%address, "BearNet control service listening on loopback");
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        tokio::select! {
            () = shutdown_signal() => {}
            () = server_shutdown.cancelled() => {}
        }
        server_shutdown.cancel();
    })
    .await
    .map_err(Error::ControlServerIo);
    shutdown.cancel();
    let _ = handles.metrics.await;
    let _ = handles.retention.await;
    served
}

#[cfg(unix)]
fn notify_systemd_ready(path: Option<&std::ffi::OsStr>) -> Result<()> {
    use std::os::unix::net::UnixDatagram;

    let Some(path) = path.filter(|path| !path.is_empty()) else {
        return Ok(());
    };
    let socket = UnixDatagram::unbound().map_err(Error::ControlServerIo)?;
    socket
        .send_to(b"READY=1", Path::new(path))
        .map_err(Error::ControlServerIo)
        .map(|_| ())
}

#[cfg(not(unix))]
fn notify_systemd_ready(path: Option<&std::ffi::OsStr>) -> Result<()> {
    let _ = path;
    Ok(())
}

fn prepare_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(Error::ControlServerIo)?;
    }
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    #[test]
    fn readiness_notification_uses_the_supplied_systemd_socket() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        notify_systemd_ready(Some(path.as_os_str())).unwrap();

        let mut bytes = [0_u8; 32];
        let count = receiver.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..count], b"READY=1");
    }
}
