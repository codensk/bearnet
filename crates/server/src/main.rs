use bearnet_server::ServerConfig;
use std::{ffi::OsString, process::ExitCode};
use tokio_util::sync::CancellationToken;

const USAGE: &str = "usage: bearnet-server run --config <path>";

fn parse_config(arguments: Vec<OsString>) -> Result<Option<std::path::PathBuf>, String> {
    if arguments.len() == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
        println!("{USAGE}");
        return Ok(None);
    }
    if arguments.len() != 3 || arguments[0] != "run" || arguments[1] != "--config" {
        return Err(USAGE.to_owned());
    }
    Ok(Some(std::path::PathBuf::from(&arguments[2])))
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let config = match parse_config(std::env::args_os().skip(1).collect()) {
        Ok(Some(path)) => match ServerConfig::load(path) {
            Ok(mut config) => {
                if let Err(error) = config.load_runtime_snapshot().await {
                    eprintln!("bearnet-server: {error}");
                    return ExitCode::from(1);
                }
                config
            }
            Err(error) => {
                eprintln!("bearnet-server: {error}");
                return ExitCode::from(1);
            }
        },
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-server: {error}");
            return ExitCode::from(1);
        }
    };
    let shutdown = CancellationToken::new();
    let running = bearnet_server::run(config, shutdown.clone());
    tokio::pin!(running);
    let result = tokio::select! {
        result = &mut running => result,
        _ = shutdown_signal() => {
            shutdown.cancel();
            running.await
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-server: {error}");
            ExitCode::from(1)
        }
    }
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
