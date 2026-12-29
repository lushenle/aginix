//! Production server binary entry point for Aginix.

use std::{env, process::ExitCode};

use aginix::{
    init_server_tracing, parse_cli_args, EnvFileSecretProvider, ServerConfig, ServerRuntimeAssembly,
};

const USAGE: &str = "usage: aginix-server --config <path> [--check-config] (or set AGINIX_CONFIG)";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aginix-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| format!("CLI arguments must be valid UTF-8\n{USAGE}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let env_config = env::var("AGINIX_CONFIG").ok();

    let cli = parse_cli_args(args, env_config).map_err(|err| format!("{err}\n{USAGE}"))?;
    let config = ServerConfig::from_file(&cli.config_path)
        .map_err(|err| format!("failed to load configuration: {err}"))?;
    let secrets = EnvFileSecretProvider::new();

    if cli.check_only {
        let report = ServerRuntimeAssembly::check_config(&config, &secrets)
            .map_err(|err| format!("configuration check failed: {err}"))?;
        println!(
            "aginix-server config ok: bind={} authorities={} synthesis={} audit={} metrics={}",
            report.bind_addr,
            report.authority_count,
            report.synthesis_enabled,
            report.audit_enabled,
            report.metrics_enabled
        );
        return Ok(());
    }

    let otel_provider = init_server_tracing("aginix");

    let built = ServerRuntimeAssembly::build(&config, secrets)
        .map_err(|err| format!("failed to build server runtime: {err}"))?;
    let bind_addr = built.bind_addr();
    let synthesis = built.synthesis_enabled();
    let audit = built.audit_enabled();
    let metrics = built.metrics_enabled();

    let server = built
        .bind()
        .await
        .map_err(|err| format!("failed to bind HTTP listener on {bind_addr}: {err}"))?;

    let local_addr = server.local_addr();
    let shutdown_handle = server.shutdown_handle();
    tokio::spawn(async move {
        wait_for_termination_signal().await;
        shutdown_handle.shutdown();
    });

    tracing::info!(
        target: "aginix::server",
        addr = %local_addr,
        synthesis,
        audit,
        metrics,
        "aginix-server listening"
    );

    server
        .run()
        .await
        .map_err(|err| format!("HTTP server stopped with error: {err}"))?;
    let _ = otel_provider.shutdown();
    Ok(())
}
async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
