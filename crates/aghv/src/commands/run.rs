//! `ahv run`: admit, execute, and audit a task.

use aghv_audit::{AuditEvent, AuditLog};
use aghv_policy::{ApprovalGate, ApprovalOutcome, Decision, DenyAll, PolicyEngine};
use aghv_sandbox::{LocalProcessSandbox, Sandbox};
use anyhow::{bail, Result};
use clap::Args;

use super::{default_policy, TaskArgs};

#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub task: TaskArgs,

    /// Automatically approve tasks that policy escalates to an approval gate.
    #[arg(long)]
    pub auto_approve: bool,
}

pub fn run(args: &RunArgs) -> Result<()> {
    let spec = args.task.to_spec()?;
    let engine = PolicyEngine::new(default_policy());
    let mut audit = AuditLog::new();

    audit.append(AuditEvent::TaskSubmitted {
        task_id: spec.id,
        description: spec.description.clone(),
    })?;

    let decision = engine.evaluate(&spec);
    audit.append(AuditEvent::PolicyDecision {
        task_id: spec.id,
        verdict: format!("{decision:?}"),
    })?;

    match decision {
        Decision::Allow { .. } => {}
        Decision::RequireApproval { reason } => {
            let outcome = if args.auto_approve {
                ApprovalOutcome::Approved {
                    approver: "cli --auto-approve".into(),
                }
            } else {
                DenyAll.request(&spec)
            };
            let approved = matches!(outcome, ApprovalOutcome::Approved { .. });
            let resolved_by = match &outcome {
                ApprovalOutcome::Approved { approver }
                | ApprovalOutcome::Rejected { approver, .. } => approver.clone(),
            };
            audit.append(AuditEvent::ApprovalResolved {
                task_id: spec.id,
                approved,
                approver: resolved_by,
            })?;
            if !approved {
                bail!(
                    "task requires approval ({reason:?}); re-run with --auto-approve \
                     to approve it yourself"
                );
            }
        }
        Decision::Deny { reason } => {
            bail!("task denied by policy: {reason:?}");
        }
    }

    let sandbox = LocalProcessSandbox::new();
    let report = sandbox.execute(&spec)?;

    audit.append(AuditEvent::TaskFinished {
        task_id: spec.id,
        exit_code: report.exit_code,
        limit_exceeded: report.limit_exceeded,
    })?;
    audit.verify()?;

    print!("{}", report.stdout);
    eprint!("{}", report.stderr);
    tracing::info!(
        task = %spec.id,
        exit_code = ?report.exit_code,
        audit_records = audit.len(),
        "task finished"
    );

    if !report.succeeded() {
        bail!("task failed (exit code {:?})", report.exit_code);
    }
    Ok(())
}
