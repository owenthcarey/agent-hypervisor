//! `aghv` — the Agent Hypervisor command-line interface.
//!
//! This binary wires the workspace crates together end to end: it builds a
//! task from CLI arguments, runs it through the policy engine, executes it
//! in a sandbox when admitted, and records everything in an audit log.

mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "aghv",
    version,
    about = "Secure execution layer for autonomous AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command as a sandboxed, policy-checked task.
    Run(commands::run::RunArgs),
    /// Evaluate a task against the policy without executing it.
    Check(commands::check::CheckArgs),
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => commands::run::run(&args),
        Command::Check(args) => commands::check::check(&args),
    }
}
