use std::path::PathBuf;

use aghv_audit::verify_file;
use aghv_core::TaskId;
use anyhow::{bail, Result};
use clap::{Args, Subcommand};

use super::audit_path;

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
            for record in records.iter().filter(|record| {
                args.task
                    .is_none_or(|task| event_task_id(&record.event) == task)
            }) {
                println!("{}", serde_json::to_string(record)?);
            }
        }
    }
    Ok(())
}

fn event_task_id(event: &aghv_audit::AuditEvent) -> TaskId {
    use aghv_audit::AuditEvent;
    match event {
        AuditEvent::TaskSubmitted { task_id, .. }
        | AuditEvent::PolicyDecision { task_id, .. }
        | AuditEvent::TaskStatusChanged { task_id, .. }
        | AuditEvent::ApprovalResolved { task_id, .. }
        | AuditEvent::BackendSelected { task_id, .. }
        | AuditEvent::BackendRejected { task_id, .. }
        | AuditEvent::ExecutionLeaseAcquired { task_id, .. }
        | AuditEvent::CancellationRequested { task_id, .. }
        | AuditEvent::ExecutionRecovered { task_id, .. }
        | AuditEvent::TaskFinished { task_id, .. }
        | AuditEvent::TaskFailed { task_id, .. }
        | AuditEvent::Snapshot { task_id, .. } => *task_id,
    }
}
