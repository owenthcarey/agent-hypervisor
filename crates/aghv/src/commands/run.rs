use std::io::Write;
use std::path::PathBuf;

use aghv_audit::{AuditEvent, FileAuditLog};
use aghv_core::{Task, TaskStatus};
use aghv_executor::{ApprovalRecord, ExecutionPlan, ExecutionRequirements, PreparedAdmission};
use aghv_policy::Decision;
use aghv_sandbox::{LinuxSandbox, Sandbox, SecurityLevel, UnsafeLocalProcessSandbox};
use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};

use super::{audit_path, TaskArgs};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BackendChoice {
    Secure,
    UnsafeLocal,
}

impl BackendChoice {
    pub const fn requirements(self) -> ExecutionRequirements {
        match self {
            Self::Secure => ExecutionRequirements::secure_local(),
            Self::UnsafeLocal => ExecutionRequirements::unsafe_local(),
        }
    }
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub task: TaskArgs,

    #[arg(long, value_enum, default_value_t = BackendChoice::Secure)]
    pub backend: BackendChoice,

    /// Required in addition to `--backend unsafe-local`.
    #[arg(long)]
    pub allow_unsafe: bool,

    /// Issue a digest-bound local approval for an escalated task.
    #[arg(long)]
    pub auto_approve: bool,

    /// Durable audit log. Defaults to the user state directory.
    #[arg(long)]
    pub audit_log: Option<PathBuf>,
}

pub fn run(args: &RunArgs) -> Result<()> {
    let spec = args.task.to_spec()?;
    let audit_path = audit_path(args.audit_log.as_deref(), true)?;
    let prepared = PreparedAdmission::prepare_with_requirements(
        spec.clone(),
        args.task.load_policy()?,
        args.task.workspace(),
        args.backend
            .requirements()
            .with_evidence_paths(audit_path.clone(), None),
    )?;
    let mut task = Task::new(spec);
    if audit_path.starts_with(prepared.workspace()) {
        bail!(
            "audit log {} resolves inside workspace {}; choose a path outside the sandbox",
            audit_path.display(),
            prepared.workspace().display()
        );
    }
    let mut audit = FileAuditLog::open(&audit_path)
        .with_context(|| format!("open audit log {}", audit_path.display()))?;
    tracing::info!(path = %audit_path.display(), "using durable audit log");

    audit.append(AuditEvent::TaskSubmitted {
        task_id: task.spec.id,
        description: task.spec.description.clone(),
        task_digest: prepared.task_digest().into(),
        request_digest: prepared.request_digest().into(),
        command: task.spec.command.clone(),
        workspace: prepared.workspace().display().to_string(),
        capabilities: task.spec.capabilities.iter().cloned().collect(),
        limits: task.spec.limits.clone(),
        execution_requirements: Some(prepared.requirements().clone()),
    })?;
    audit.append(AuditEvent::PolicyDecision {
        task_id: task.spec.id,
        policy: prepared.policy().name.clone(),
        policy_digest: prepared.policy_digest().into(),
        evaluation: prepared.evaluation().clone(),
    })?;

    let approval = resolve_policy(args, &prepared, &mut task, &mut audit)?;
    let plan = prepared.admit(approval)?;
    let backend = select_backend(args, &plan, &mut task, &mut audit)?;
    execute_plan(&plan, backend.as_ref(), &mut task, &mut audit)
}

fn resolve_policy(
    args: &RunArgs,
    prepared: &PreparedAdmission,
    task: &mut Task,
    audit: &mut FileAuditLog,
) -> Result<Option<ApprovalRecord>> {
    match &prepared.evaluation().decision {
        Decision::Deny { reason } => {
            transition(task, TaskStatus::Cancelled, "policy denied task", audit)?;
            bail!("task denied by policy: {reason:?}");
        }
        Decision::RequireApproval { reason } => {
            transition(
                task,
                TaskStatus::AwaitingApproval,
                "policy requires approval",
                audit,
            )?;
            if !args.auto_approve {
                audit.append(AuditEvent::ApprovalResolved {
                    task_id: task.spec.id,
                    approved: false,
                    approver: "cli-deny-default".into(),
                    request_digest: prepared.request_digest().into(),
                    expires_at: None,
                    reason: Some("no approval was supplied".into()),
                })?;
                transition(
                    task,
                    TaskStatus::Cancelled,
                    "no approval was supplied",
                    audit,
                )?;
                bail!(
                    "task requires approval ({reason:?}); inspect the request digest and re-run with --auto-approve"
                );
            }
            let approval = prepared.approve("cli --auto-approve");
            audit.append(AuditEvent::ApprovalResolved {
                task_id: task.spec.id,
                approved: true,
                approver: approval.approver.clone(),
                request_digest: approval.request_digest.clone(),
                expires_at: Some(approval.expires_at),
                reason: Some("policy escalation auto-approved by explicit CLI flag".into()),
            })?;
            Ok(Some(approval))
        }
        Decision::Allow { .. } if matches!(args.backend, BackendChoice::UnsafeLocal) => {
            transition(
                task,
                TaskStatus::AwaitingApproval,
                "unsafe backend requires explicit acknowledgement",
                audit,
            )?;
            if !args.allow_unsafe {
                audit.append(AuditEvent::ApprovalResolved {
                    task_id: task.spec.id,
                    approved: false,
                    approver: "cli-deny-default".into(),
                    request_digest: prepared.request_digest().into(),
                    expires_at: None,
                    reason: Some("unsafe backend was not acknowledged".into()),
                })?;
                transition(
                    task,
                    TaskStatus::Cancelled,
                    "unsafe backend was not acknowledged",
                    audit,
                )?;
                bail!("--backend unsafe-local also requires --allow-unsafe");
            }
            let approval = prepared.approve("cli --allow-unsafe");
            audit.append(AuditEvent::ApprovalResolved {
                task_id: task.spec.id,
                approved: true,
                approver: approval.approver.clone(),
                request_digest: approval.request_digest.clone(),
                expires_at: Some(approval.expires_at),
                reason: Some("unsafe backend explicitly acknowledged".into()),
            })?;
            Ok(Some(approval))
        }
        Decision::Allow { .. } => Ok(None),
    }
}

fn select_backend(
    args: &RunArgs,
    plan: &ExecutionPlan,
    task: &mut Task,
    audit: &mut FileAuditLog,
) -> Result<Box<dyn Sandbox>> {
    let backend: Box<dyn Sandbox> = match args.backend {
        BackendChoice::Secure => Box::new(LinuxSandbox::new(std::env::current_exe()?)),
        BackendChoice::UnsafeLocal if args.allow_unsafe => {
            Box::new(UnsafeLocalProcessSandbox::acknowledged())
        }
        BackendChoice::UnsafeLocal => {
            audit.append(AuditEvent::BackendRejected {
                task_id: task.spec.id,
                backend: "unsafe-local-process".into(),
                reasons: vec!["--allow-unsafe was not supplied".into()],
            })?;
            transition(
                task,
                TaskStatus::Failed,
                "unsafe backend was not acknowledged",
                audit,
            )?;
            bail!("--backend unsafe-local also requires --allow-unsafe");
        }
    };

    let support = backend.support(plan);
    if !support.can_execute() {
        let mut reasons = support.notes;
        reasons.extend(
            support
                .unsupported_capabilities
                .into_iter()
                .map(|capability| format!("unsupported capability: {capability}")),
        );
        reasons.extend(support.unsupported_limits);
        reasons.extend(support.plan_rejections);
        audit.append(AuditEvent::BackendRejected {
            task_id: task.spec.id,
            backend: support.backend,
            reasons: reasons.clone(),
        })?;
        transition(
            task,
            TaskStatus::Failed,
            "backend rejected execution plan",
            audit,
        )?;
        bail!("backend rejected execution plan: {}", reasons.join("; "));
    }
    audit.append(AuditEvent::BackendSelected {
        task_id: task.spec.id,
        backend: backend.backend_name().into(),
        plan_digest: plan.plan_digest().into(),
        security_level: security_level_name(support.security_level).into(),
    })?;
    transition(task, TaskStatus::Running, "execution started", audit)?;
    Ok(backend)
}

fn execute_plan(
    plan: &ExecutionPlan,
    backend: &dyn Sandbox,
    task: &mut Task,
    audit: &mut FileAuditLog,
) -> Result<()> {
    let report = match backend.execute(plan) {
        Ok(report) => report,
        Err(error) => {
            audit.append(AuditEvent::TaskFailed {
                task_id: task.spec.id,
                stage: "execution".into(),
                error: error.to_string(),
            })?;
            transition(task, TaskStatus::Failed, "sandbox execution error", audit)?;
            return Err(error.into());
        }
    };
    let final_status = if report.succeeded() {
        TaskStatus::Completed
    } else {
        TaskStatus::Failed
    };
    audit.append(AuditEvent::TaskFinished {
        task_id: task.spec.id,
        exit_code: report.exit_code(),
        termination: report.termination.clone(),
        stdout_bytes: report.stdout_bytes,
        stderr_bytes: report.stderr_bytes,
        stdout_sha256: report.stdout_sha256.clone(),
        stderr_sha256: report.stderr_sha256.clone(),
        output_truncated: report.output_truncated,
    })?;
    transition(task, final_status, "execution finished", audit)?;
    audit.verify()?;

    std::io::stdout().write_all(&report.stdout)?;
    std::io::stderr().write_all(&report.stderr)?;
    if report.output_truncated {
        eprintln!("aghv: captured output was truncated at the configured limit");
    }
    if !report.succeeded() {
        bail!("task failed: {:?}", report.termination);
    }
    Ok(())
}

fn transition(
    task: &mut Task,
    next: TaskStatus,
    detail: &str,
    audit: &mut FileAuditLog,
) -> Result<()> {
    let from = task.status;
    task.transition(next)?;
    audit.append(AuditEvent::TaskStatusChanged {
        task_id: task.spec.id,
        from,
        to: next,
        detail: detail.into(),
    })?;
    Ok(())
}

const fn security_level_name(level: SecurityLevel) -> &'static str {
    match level {
        SecurityLevel::KernelEnforced => "kernel_enforced",
        SecurityLevel::Unsafe => "unsafe",
        SecurityLevel::Unavailable => "unavailable",
    }
}
