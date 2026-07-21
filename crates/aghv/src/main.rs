//! `aghv` — Agent Hypervisor command-line interface.

mod commands;

use std::ffi::OsStr;
use std::process::ExitCode;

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
    /// Manage durable tasks and transactional workspace changes.
    Task(commands::task::TaskCommandArgs),
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let code = error_exit_code(&error);
            eprintln!("Error: {error:#}");
            ExitCode::from(code)
        }
    }
}

fn run_cli() -> Result<()> {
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
        Command::Task(args) => commands::task::task(&args),
    }
}

fn error_exit_code(error: &anyhow::Error) -> u8 {
    if let Some(error) = error.downcast_ref::<aghv_control::ControlError>() {
        return match error {
            aghv_control::ControlError::NotFound(_) => 20,
            aghv_control::ControlError::ApprovalRequired(_)
            | aghv_control::ControlError::ApprovalExpired { .. }
            | aghv_control::ControlError::InvalidApproval(_)
            | aghv_control::ControlError::InvalidState { .. }
            | aghv_control::ControlError::WorkspaceRecoveryRequired(_) => 21,
            aghv_control::ControlError::LeaseConflict(_)
            | aghv_control::ControlError::LeaseMismatch(_)
            | aghv_control::ControlError::LeaseStillActive { .. }
            | aghv_control::ControlError::WorkerStillActive { .. } => 22,
            aghv_control::ControlError::UnsupportedSchema(_)
            | aghv_control::ControlError::Integrity(_)
            | aghv_control::ControlError::Snapshot(_) => 23,
            aghv_control::ControlError::Audit(_) => 40,
            aghv_control::ControlError::Io { .. }
            | aghv_control::ControlError::Serialize(_)
            | aghv_control::ControlError::AlreadyExists(_)
            | aghv_control::ControlError::InvalidTransition { .. }
            | aghv_control::ControlError::Admission(_)
            | aghv_control::ControlError::MissingAuditLog(_) => 24,
        };
    }
    if let Some(error) = error.downcast_ref::<aghv_executor::AdmissionError>() {
        return match error {
            aghv_executor::AdmissionError::Denied(_) => 10,
            aghv_executor::AdmissionError::ApprovalRequired { .. }
            | aghv_executor::AdmissionError::ApprovalMismatch
            | aghv_executor::AdmissionError::ApprovalExpired(_) => 11,
            aghv_executor::AdmissionError::InvalidTask(_)
            | aghv_executor::AdmissionError::InvalidPolicy(_)
            | aghv_executor::AdmissionError::Workspace { .. }
            | aghv_executor::AdmissionError::Serialize(_)
            | aghv_executor::AdmissionError::Snapshot(_) => 12,
        };
    }
    if error.downcast_ref::<aghv_audit::AuditError>().is_some() {
        return 40;
    }
    if let Some(error) = error.downcast_ref::<aghv_sandbox::SandboxError>() {
        return match error {
            aghv_sandbox::SandboxError::Unsupported(_)
            | aghv_sandbox::SandboxError::MissingDependency(_) => 30,
            aghv_sandbox::SandboxError::Spawn(_)
            | aghv_sandbox::SandboxError::Io(_)
            | aghv_sandbox::SandboxError::Setup(_)
            | aghv_sandbox::SandboxError::Control(_)
            | aghv_sandbox::SandboxError::Workspace(_)
            | aghv_sandbox::SandboxError::OutputReaderPanicked => 31,
        };
    }
    1
}
