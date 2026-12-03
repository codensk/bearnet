use bearnet_control::{
    AvailablePorts, ControlConfig, ControlDb, Result, SettingsHelper, SettingsService,
    ValidatedSettings,
};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

struct FixtureHelper;

impl SettingsHelper for FixtureHelper {
    fn render_config(&self, _revision: u64, _settings: &ValidatedSettings) -> Result<()> {
        Ok(())
    }

    fn reload(&self, _revision: u64) -> Result<()> {
        Ok(())
    }

    fn rollback(&self, _revision: u64) -> Result<()> {
        Ok(())
    }
}

fn main() -> std::result::Result<(), Box<dyn Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let [config_path, admin_port, udp_port, mtu, websocket_path] = arguments.as_slice() else {
        return Err("usage: apply-settings-fixture <control.toml> <admin-port> <udp-port> <mtu> <websocket-path>".into());
    };
    let config = ControlConfig::load(config_path)?;
    let db = Arc::new(ControlDb::open(&config.database_path)?);
    let shutdown = CancellationToken::new();
    let settings = SettingsService::new_with_shutdown(
        db,
        config.settings.clone(),
        Arc::new(AvailablePorts),
        Arc::new(FixtureHelper),
        shutdown.clone(),
    )?;
    let current = settings.current()?;
    let mut input = config.settings;
    input.admin_port = admin_port.parse()?;
    input.panel_url = format!("https://{}:{}", input.domain, input.admin_port);
    let udp_port = udp_port.parse::<u16>()?;
    let public_udp_ip = input.public_udp_endpoint.ip();
    input.direct_udp_listen = SocketAddr::new(input.direct_udp_listen.ip(), udp_port);
    input.public_udp_endpoint = SocketAddr::new(public_udp_ip, udp_port);
    input.mtu = mtu.parse()?;
    input.websocket_path = websocket_path.to_owned();

    let view = settings.apply_at("root-e2e-fixture", current.revision, input)?;
    if !view.restart_required || !shutdown.is_cancelled() {
        return Err("committed settings did not initiate restart".into());
    }
    println!(
        "SETTINGS_REVISION_RESTART_REQUIRED revision={} shutdown=true",
        view.revision
    );
    Ok(())
}
