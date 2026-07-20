//! `aghv` — Agent Hypervisor command-line interface.

mod commands;

use std::ffi::OsStr;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "aghv",
    version,
    about = "Fail-closed execution layer for autonomous AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Admit, execute, and durably audit a task.
    Run(commands::run::RunArgs),
    /// Evaluate and explain a task without executing it.
    Check(commands::check::CheckArgs),
    /// Validate policy files.
    Policy(commands::policy::PolicyArgs),
    /// Inspect and verify durable audit logs.
    Audit(commands::audit::AuditArgs),
    /// Report available security backends and kernel support.
    Doctor(commands::doctor::DoctorArgs),
}

fn main() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(OsStr::new("__sandbox-init")) {
        aghv_sandbox::run_sandbox_init()?;
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Run(args) => commands::run::run(&args),
        Command::Check(args) => commands::check::check(&args),
        Command::Policy(args) => commands::policy::policy(&args),
        Command::Audit(args) => commands::audit::audit(&args),
        Command::Doctor(args) => commands::doctor::doctor(&args),
    }
}
