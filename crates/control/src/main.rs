use bearnet_control::{
    http::AdminServices, production_router, spawn_schedulers, AdminAuthService, AuditService,
    AuthorizationService, BackupService, ControlConfig, ControlDb, Error, HttpsProfileConfig,
    MaintenanceJournal, MaintenanceService, MetricsService, ProfileService, ProfileServiceConfig,
    ProfileTransportMode, Result, SettingsService, SystemPortChecker, UnavailableSettingsHelper,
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
    let config = match config_argument() {
        Some(path) => path,
        None => {
            eprintln!("usage: bearnet-control --config <control.toml>");
            return ExitCode::from(2);
        }
    };
    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-control: {error}");
            ExitCode::FAILURE
        }
    }
}

fn config_argument() -> Option<PathBuf> {
    let mut arguments = std::env::args_os().skip(1);
    match (arguments.next(), arguments.next(), arguments.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    }
}

async fn run(config_path: PathBuf) -> Result<()> {
    BackupService::recover_interrupted(&config_path)?;
    let config = ControlConfig::load(&config_path)?;
    prepare_parent(&config.database_path)?;
    prepare_parent(&config.runtime_path)?;
    let db = Arc::new(ControlDb::open(&config.database_path)?);
    db.migrate()?;
    MaintenanceJournal::new(Arc::clone(&db)).recover_interrupted()?;
    let shutdown = CancellationToken::new();
    let settings = Arc::new(SettingsService::new_with_shutdown(
        Arc::clone(&db),
        config.settings.clone(),
        Arc::new(SystemPortChecker),
        Arc::new(UnavailableSettingsHelper),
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
        maintenance: Arc::new(MaintenanceService::new(&config.maintenance_socket)),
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
