use bearnet_gateway::{run_gateway_with_runtime, GatewayConfig, GatewayRuntimeReloader};
use std::{ffi::OsString, path::PathBuf, process::ExitCode};
use tokio_util::sync::CancellationToken;

const USAGE: &str = "usage: bearnet-gateway run --config <path>";

fn parse_config(arguments: Vec<OsString>) -> Result<Option<PathBuf>, String> {
    if arguments.len() == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
        println!("{USAGE}");
        return Ok(None);
    }
    if arguments.len() != 3 || arguments[0] != "run" || arguments[1] != "--config" {
        return Err(USAGE.to_owned());
    }
    Ok(Some(PathBuf::from(&arguments[2])))
}

async fn run(path: PathBuf) -> Result<(), String> {
    let (mut config, runtime_path) = GatewayConfig::load(path)
        .map_err(|error| format!("configuration is invalid: {error}"))?;
    let (initial_revision, credential_hashes) = GatewayRuntimeReloader::load(&runtime_path)
        .await
        .map_err(|error| format!("runtime snapshot loading failed: {error}"))?;
    config.credential_hashes = credential_hashes;
    let shutdown = CancellationToken::new();
    let running = run_gateway_with_runtime(
        config,
        runtime_path,
        initial_revision,
        shutdown.clone(),
    );
    tokio::pin!(running);
    let result = tokio::select! {
        result = &mut running => result,
        _ = shutdown_signal() => {
            shutdown.cancel();
            running.await
        }
    };
    result.map_err(|error| error.to_string())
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

#[tokio::main]
async fn main() -> ExitCode {
    let path = match parse_config(std::env::args_os().skip(1).collect()) {
        Ok(Some(path)) => path,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-gateway: {error}");
            return ExitCode::from(2);
        }
    };
    match run(path).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-gateway: {error}");
            ExitCode::FAILURE
        }
    }
}
