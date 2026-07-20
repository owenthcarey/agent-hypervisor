use std::path::PathBuf;

use aghv_audit::verify_file;
use aghv_control::ControlStore;
use aghv_core::TaskId;
use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use serde_json::json;

use super::{audit_path, control_path};

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    command: AuditCommand,
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Verify the hash chain and durable head checkpoint.
    Verify(AuditFileArgs),
    /// Print verified audit records as JSON.
    Show(AuditShowArgs),
    /// Deliver pending durable events and cross-check task state and artifacts.
    Reconcile(AuditReconcileArgs),
}

#[derive(Debug, Args)]
struct AuditFileArgs {
    #[arg(long)]
    audit_log: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct AuditShowArgs {
    #[arg(long)]
    audit_log: Option<PathBuf>,
    #[arg(long)]
    task: Option<TaskId>,
}

#[derive(Debug, Args)]
struct AuditReconcileArgs {
    /// Durable control-plane directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

pub fn audit(args: &AuditArgs) -> Result<()> {
    match &args.command {
        AuditCommand::Verify(args) => {
            let path = audit_path(args.audit_log.as_deref(), false)?;
            if !path.is_file() {
                bail!("audit log {} does not exist", path.display());
            }
            let records = verify_file(&path)?;
            println!("verified {} records in {}", records.len(), path.display());
        }
        AuditCommand::Show(args) => {
            let path = audit_path(args.audit_log.as_deref(), false)?;
            if !path.is_file() {
                bail!("audit log {} does not exist", path.display());
            }
            let records = verify_file(&path)?;
            for record in records
                .iter()
                .filter(|record| args.task.is_none_or(|task| record.event.task_id() == task))
            {
                println!("{}", serde_json::to_string(record)?);
            }
        }
        AuditCommand::Reconcile(args) => {
            let state_path = control_path(args.state_dir.as_deref())?;
            let store = ControlStore::open(&state_path)?;
            let reconciliation = store.reconcile_all_audits()?;
            let verification = store.verify_all()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "state_dir": state_path,
                    "reconciliation": reconciliation,
                    "verification": verification,
                }))?
            );
        }
    }
    Ok(())
}
