//! KeySentinel command-line entry point.
//!
//! Three subcommands:
//!   - `proxy`    run the inspection proxy until Ctrl-C or a kill.
//!   - `run`      run a command inside the cell, egress steered through the
//!                proxy, with the credential injected (`run -- <command...>`).
//!   - `validate` load the config and knowledge base, print a summary, exit 0.
//!
//! The protected credential is read from `KS_INJECT_KEY` at launch and is never
//! written to logs or incident reports in clear text.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keysentinel::cell;
use keysentinel::config::Config;
use keysentinel::incident::IncidentWriter;
use keysentinel::killswitch::KillSwitch;
use keysentinel::proxy::Proxy;
use keysentinel::redact::Redactor;
use keysentinel::spec::SpecStore;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

/// The environment variable carrying the credential to inject into the cell.
const INJECT_KEY_ENV: &str = "KS_INJECT_KEY";

#[derive(Parser)]
#[command(
    name = "keysentinel",
    version,
    about = "A behavioral trust boundary for API keys and MCP tools."
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, global = true, default_value = "keysentinel.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the inspection proxy until Ctrl-C or a kill.
    Proxy,
    /// Run a command inside the cell (egress via the proxy, credential injected).
    ///
    /// Everything after `--` is the command and its arguments.
    Run {
        /// The command to run, e.g. `-- curl https://api.openai.com/v1/models`.
        #[arg(trailing_var_arg = true, last = true, required = true)]
        command: Vec<String>,
    },
    /// Load the config and knowledge base, print a summary, and exit.
    Validate,
}

/// Resolve the credential injection from the config and the environment.
/// A credential present in the environment with no variable name to expose it
/// under is a configuration error: the cell would run without it, silently.
fn resolve_inject(
    key_env: Option<String>,
    value: Option<String>,
) -> Result<Option<(String, String)>> {
    match (key_env, value) {
        (Some(name), Some(value)) => Ok(Some((name, value))),
        (Some(_), None) => {
            tracing::warn!(
                "config sets key.env but {INJECT_KEY_ENV} is not set; running the cell with no credential"
            );
            Ok(None)
        }
        (None, Some(_)) => anyhow::bail!(
            "{INJECT_KEY_ENV} is set but the config names no [key].env to expose it under; \
             add `env = \"<NAME>\"` under [key] in the config, or unset {INJECT_KEY_ENV}"
        ),
        (None, None) => Ok(None),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    init_tracing();

    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            ExitCode::from(1)
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// A single-threaded wrapper so `main` can return [`ExitCode`] before the async
/// runtime starts. The actual work runs on a multi-threaded runtime.
fn run(cli: Cli) -> Result<ExitCode> {
    let rt = tokio::runtime::Runtime::new().context("starting the async runtime")?;
    rt.block_on(async move { dispatch(cli).await })
}

async fn dispatch(cli: Cli) -> Result<ExitCode> {
    let cfg = Config::load(&cli.config)
        .with_context(|| format!("loading config {}", cli.config.display()))?;

    let specs = Arc::new(
        SpecStore::load_dir(&cfg.specs_dir)
            .with_context(|| format!("loading specs from {}", cfg.specs_dir.display()))?,
    );
    if specs.is_empty() {
        tracing::warn!(
            dir = %cfg.specs_dir.display(),
            "no vendor specs loaded; every destination will be denied (fail-closed)"
        );
    }

    match cli.command {
        Command::Validate => validate(&cfg, &specs),
        Command::Proxy => proxy(cfg, specs).await,
        Command::Run { command } => run_cell(cfg, specs, command).await,
    }
}

fn validate(cfg: &Config, specs: &Arc<SpecStore>) -> Result<ExitCode> {
    let key_env = cfg.key.env.as_deref().unwrap_or("(none)");
    println!("KeySentinel configuration");
    println!("  listen:                {}", cfg.listen);
    println!("  mode:                  {:?}", cfg.mode);
    println!("  enforcement:           {:?}", cfg.enforcement);
    println!("  judge:                 {:?}", cfg.judge.kind);
    println!("  selective deep insp.:  {}", cfg.selective_deep_inspection);
    println!("  specs dir:             {}", cfg.specs_dir.display());
    println!("  incidents dir:         {}", cfg.incidents_dir.display());
    println!("  inject key env name:   {key_env}");
    println!("  vendors loaded:        {}", specs.vendor_count());
    println!("  egress allow-list:     {} host(s)", specs.allowlist().len());
    for host in specs.allowlist() {
        println!("      - {host}");
    }
    println!("configuration is valid.");
    Ok(ExitCode::SUCCESS)
}

/// Build the proxy and bind its listener, returning the shared handle, the
/// resolved local address, and the in-flight `serve` task.
async fn build_and_serve(
    cfg: Config,
    specs: Arc<SpecStore>,
) -> Result<(Arc<KillSwitch>, std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    // The injected credential, if any: read at launch, redacted everywhere it
    // could be logged, never printed.
    let inject_value = std::env::var(INJECT_KEY_ENV).ok();
    // A credential waiting with nowhere to go is a configuration error: the
    // cell would run without it, silently.
    resolve_inject(cfg.key.env.clone(), inject_value.clone())?;
    let redactor = Arc::new(match &inject_value {
        Some(v) => Redactor::new([v.clone()]),
        None => Redactor::default(),
    });

    let incidents = Arc::new(
        IncidentWriter::new(&cfg.incidents_dir)
            .with_context(|| format!("opening incidents dir {}", cfg.incidents_dir.display()))?,
    );
    let kill = Arc::new(KillSwitch::new());

    let listen = cfg.listen.clone();
    let (proxy, judge_rx) = Proxy::new(cfg, specs, redactor, kill.clone(), incidents);

    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding listener on {listen}"))?;
    let local = listener.local_addr().context("reading local listener address")?;

    let serve = tokio::spawn(async move {
        if let Err(e) = proxy.serve(listener, judge_rx).await {
            tracing::error!(error = %e, "proxy serve loop ended with error");
        }
    });

    Ok((kill, local, serve))
}

async fn proxy(cfg: Config, specs: Arc<SpecStore>) -> Result<ExitCode> {
    let (kill, local, serve) = build_and_serve(cfg, specs).await?;
    tracing::info!(listen = %local, "proxy listening; press Ctrl-C to stop");

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Ctrl-C received; shutting down");
            kill.fire();
        }
        _ = kill.wait() => {
            tracing::warn!("kill switch fired; shutting down");
        }
    }
    serve.abort();
    Ok(ExitCode::SUCCESS)
}

async fn run_cell(cfg: Config, specs: Arc<SpecStore>, command: Vec<String>) -> Result<ExitCode> {
    // Compute the credential injection from the config + environment.
    let inject = resolve_inject(cfg.key.env.clone(), std::env::var(INJECT_KEY_ENV).ok())?;

    let (kill, local, serve) = build_and_serve(cfg, specs).await?;
    tracing::info!(proxy = %local, "cell egress will be proxied through this address");

    let code = cell::run_cell(command, local, inject, kill.clone()).await?;

    // The cell is done: tear the proxy down.
    kill.fire();
    serve.abort();

    // Map the cell's exit code onto the process exit code (clamped to u8).
    let clamped = code.clamp(0, 255) as u8;
    Ok(ExitCode::from(clamped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_is_resolved_from_config_and_environment() {
        let got = resolve_inject(Some("K".into()), Some("v".into())).unwrap();
        assert_eq!(got, Some(("K".into(), "v".into())));
    }

    #[test]
    fn no_credential_anywhere_is_not_an_error() {
        assert_eq!(resolve_inject(None, None).unwrap(), None);
    }

    #[test]
    fn config_without_a_value_is_not_an_error() {
        assert_eq!(resolve_inject(Some("K".into()), None).unwrap(), None);
    }

    /// The silent case this guards: a credential in the environment, no name
    /// to expose it under. The cell must not start without it.
    #[test]
    fn a_credential_with_nowhere_to_go_is_an_error() {
        let err = resolve_inject(None, Some("v".into())).unwrap_err();
        assert!(
            err.to_string().contains("KS_INJECT_KEY"),
            "unexpected error: {err}"
        );
    }
}
