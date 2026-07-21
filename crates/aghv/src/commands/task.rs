use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aghv_audit::{append_file, AuditEvent, FileAuditLog};
use aghv_control::{
    ApprovalDecision, BackendSelectionAudit, ControlError, ControlStore, ExecutionLease,
    ExecutionOutcome, PersistedTask,
};
use aghv_core::{TaskId, TaskStatus};
use aghv_executor::{ExecutionPlan, PreparedAdmission};
use aghv_policy::Decision;
use aghv_sandbox::{
    BackendSupport, ExecutionControl, ExecutionDirective, LinuxSandbox, Sandbox,
    UnsafeLocalProcessSandbox,
};
use aghv_snapshot::SnapshotId;
use anyhow::{bail, Context, Result};
use chrono::TimeDelta;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use super::run::BackendChoice;
use super::{audit_path, control_path, TaskArgs};

#[derive(Debug, Args)]
pub struct TaskCommandArgs {
    /// Durable control-plane directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Durable security audit log.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    #[command(subcommand)]
    command: TaskCommand,
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    /// Persist an immutable admission request without executing it.
    Submit(SubmitArgs),
    /// List persisted tasks.
    List,
    /// Show and verify one persisted task.
    Show(TaskIdArgs),
    /// Approve the exact digest of a waiting task.
    Approve(ResolveArgs),
    /// Reject a waiting task.
    Reject(ResolveArgs),
    /// Re-admit, lease, and execute a ready task.
    Execute(ExecuteArgs),
    /// Request cancellation of a waiting or running task.
    Cancel(CancelArgs),
    /// Mark a lease abandoned after its executor crashed.
    Recover(RecoverArgs),
    /// Reconcile audit delivery and verify requests, state, events, and artifacts.
    Verify(VerifyArgs),
    /// Show the captured workspace changes for a transactional task.
    Diff(TaskIdArgs),
    /// Apply captured workspace changes to the source workspace.
    Apply(ApplyArgs),
    /// Discard staged changes or restore an already-applied base snapshot.
    Rollback(ApplyArgs),
    /// Submit a new task that executes from an immutable prior snapshot.
    Replay(ReplayArgs),
    /// Show and verify one immutable workspace snapshot.
    Snapshot(SnapshotArgs),
    /// List immutable snapshots belonging to a task.
    Snapshots(TaskIdArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WorkspaceChoice {
    Direct,
    Transactional,
}

#[derive(Debug, Args)]
struct SubmitArgs {
    #[command(flatten)]
    task: TaskArgs,

    #[arg(long, value_enum, default_value_t = BackendChoice::Secure)]
    backend: BackendChoice,

    /// Acknowledge that unsafe-local cannot enforce capabilities or hard OS limits.
    #[arg(long)]
    allow_unsafe: bool,

    /// Run from an immutable snapshot and stage all writes until explicit apply.
    #[arg(long, value_enum, default_value_t = WorkspaceChoice::Transactional)]
    workspace_mode: WorkspaceChoice,
}

#[derive(Debug, Args)]
struct TaskIdArgs {
    task_id: TaskId,
}

#[derive(Debug, Args)]
struct ResolveArgs {
    task_id: TaskId,

    #[arg(long, default_value = "local-operator")]
    approver: String,

    #[arg(long, default_value = "reviewed exact persisted request")]
    reason: String,

    /// Approval validity, capped at 24 hours.
    #[arg(long, default_value_t = 900)]
    valid_for_secs: i64,

    /// Confirm this security-sensitive resolution.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
struct ExecuteArgs {
    task_id: TaskId,

    /// Wait for another process to approve or reject the task.
    #[arg(long)]
    wait: bool,

    #[arg(long, default_value_t = 900)]
    wait_timeout_secs: u64,

    /// Required again before executing an unsafe-local request.
    #[arg(long)]
    allow_unsafe: bool,

    /// Print an execution summary instead of replaying captured task output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CancelArgs {
    task_id: TaskId,

    #[arg(long, default_value = "local-operator")]
    requested_by: String,

    #[arg(long, default_value = "operator requested cancellation")]
    reason: String,
}

#[derive(Debug, Args)]
struct RecoverArgs {
    task_id: TaskId,

    #[arg(long, default_value = "local-operator")]
    recovered_by: String,

    #[arg(long, default_value = "executor process is no longer running")]
    reason: String,

    /// Confirm that the task will be failed, not retried automatically.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Verify one task; all tasks are verified when omitted.
    task_id: Option<TaskId>,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    task_id: TaskId,

    /// Resume a previously interrupted apply or rollback operation.
    #[arg(long)]
    recover: bool,

    /// Confirm this source-workspace mutation or transaction resolution.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
struct ReplayArgs {
    task_id: TaskId,

    /// Replay from the captured result instead of the original base snapshot.
    #[arg(long)]
    from_result: bool,
}

#[derive(Debug, Args)]
struct SnapshotArgs {
    snapshot_id: SnapshotId,
}

pub fn task(args: &TaskCommandArgs) -> Result<()> {
    let state_path = control_path(args.state_dir.as_deref())?;
    let store = ControlStore::open(&state_path)
        .with_context(|| format!("open control store {}", state_path.display()))?;
    let resolve_audit = || audit_path(args.audit_log.as_deref(), true);
    match &args.command {
        TaskCommand::Submit(command) => submit(&store, &resolve_audit()?, command),
        TaskCommand::List => list(&store),
        TaskCommand::Show(command) => show(&store, command.task_id),
        TaskCommand::Approve(command) => resolve(
            &store,
            &resolve_audit()?,
            command,
            ApprovalDecision::Approved,
        ),
        TaskCommand::Reject(command) => resolve(
            &store,
            &resolve_audit()?,
            command,
            ApprovalDecision::Rejected,
        ),
        TaskCommand::Execute(command) => execute(&store, &resolve_audit()?, command),
        TaskCommand::Cancel(command) => cancel(&store, &resolve_audit()?, command),
        TaskCommand::Recover(command) => recover(&store, &resolve_audit()?, command),
        TaskCommand::Verify(command) => verify(&store, command),
        TaskCommand::Diff(command) => diff(&store, command.task_id),
        TaskCommand::Apply(command) => apply(&store, &resolve_audit()?, command),
        TaskCommand::Rollback(command) => rollback(&store, &resolve_audit()?, command),
        TaskCommand::Replay(command) => replay(&store, &resolve_audit()?, command),
        TaskCommand::Snapshot(command) => snapshot(&store, command.snapshot_id),
        TaskCommand::Snapshots(command) => snapshots(&store, command.task_id),
    }
}

fn submit(store: &ControlStore, audit_path: &Path, args: &SubmitArgs) -> Result<()> {
    if matches!(args.backend, BackendChoice::UnsafeLocal) && !args.allow_unsafe {
        bail!("--backend unsafe-local also requires --allow-unsafe");
    }
    let workspace = std::fs::canonicalize(args.task.workspace())
        .with_context(|| format!("resolve workspace {}", args.task.workspace().display()))?;
    reject_mutable_evidence_paths(store.root(), audit_path, &workspace)?;
    ensure_audit_ready(audit_path)?;
    let spec = args.task.to_spec()?;
    let mut requirements = args
        .backend
        .requirements()
        .with_evidence_paths(audit_path.to_path_buf(), Some(store.root().to_path_buf()));
    if matches!(args.workspace_mode, WorkspaceChoice::Transactional) {
        requirements = requirements
            .with_transactional_workspace(store.prepare_transaction(spec.id, &workspace)?);
    }
    let prepared = PreparedAdmission::prepare_with_requirements(
        spec,
        args.task.load_policy()?,
        &workspace,
        requirements,
    )?;
    let backend_support = preflight(&prepared, args.backend)?;
    let persisted = store.submit(&prepared)?;
    let task_id = persisted.request.task.id;
    let audit_reconciliation = store.reconcile_audit(task_id)?;
    let persisted = store.load(task_id)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "task": persisted,
            "backend_support": backend_support,
            "audit_reconciliation": audit_reconciliation,
        }))?
    );
    Ok(())
}

fn list(store: &ControlStore) -> Result<()> {
    store.reconcile_all_audits()?;
    println!("{}", serde_json::to_string_pretty(&store.list()?)?);
    Ok(())
}

fn show(store: &ControlStore, task_id: TaskId) -> Result<()> {
    store.reconcile_audit(task_id)?;
    let task = store.load(task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn resolve(
    store: &ControlStore,
    audit_path: &Path,
    args: &ResolveArgs,
    decision: ApprovalDecision,
) -> Result<()> {
    if !args.yes {
        bail!("approval and rejection require --yes after reviewing `aghv task show`");
    }
    if !(1..=86_400).contains(&args.valid_for_secs) {
        bail!("--valid-for-secs must be between 1 and 86400");
    }
    store.reconcile_audit(args.task_id)?;
    let before = store.load(args.task_id)?;
    enforce_bound_evidence(&before, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    store.resolve_approval(
        args.task_id,
        decision,
        &args.approver,
        &args.reason,
        TimeDelta::seconds(args.valid_for_secs),
    )?;
    store.reconcile_audit(args.task_id)?;
    let task = store.load(args.task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn execute(store: &ControlStore, audit_path: &Path, args: &ExecuteArgs) -> Result<()> {
    store.reconcile_audit(args.task_id)?;
    wait_until_ready(store, args)?;
    store.reconcile_audit(args.task_id)?;
    let task = match store.ensure_ready(args.task_id) {
        Ok(task) => task,
        Err(error) => {
            let _reconciliation = store.reconcile_audit(args.task_id);
            return Err(error.into());
        }
    };
    enforce_bound_evidence(&task, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    reject_mutable_evidence_paths(store.root(), audit_path, task.request.workspace())?;
    let backend_choice = backend_choice(&task);
    if matches!(backend_choice, BackendChoice::UnsafeLocal) && !args.allow_unsafe {
        bail!("executing this persisted unsafe-local task also requires --allow-unsafe");
    }
    let prepared = task.request.prepare()?;
    if task.request.requires_approval() {
        let approval = task
            .state
            .approval
            .as_ref()
            .context("ready task has no approval envelope")?;
        store.verify_approval(&task.request, approval)?;
    }
    let admission_approval = task
        .request
        .approval_for_admission(task.state.approval.as_ref())?;
    let plan = prepared.admit(admission_approval)?;
    let backend = make_backend(backend_choice)?;
    let support = backend.support(&plan);
    if !support.can_execute() {
        append_file(
            audit_path,
            AuditEvent::BackendRejected {
                task_id: args.task_id,
                backend: support.backend.clone(),
                reasons: support_reasons(&support),
            },
        )?;
        bail!(
            "backend rejected persisted execution plan: {}",
            support_reasons(&support).join("; ")
        );
    }

    let selection = BackendSelectionAudit {
        backend: backend.backend_name().into(),
        plan_digest: plan.plan_digest().into(),
        security_level: security_level(&support).into(),
    };
    let lease = store.acquire_execution(args.task_id, &selection)?;
    if let Err(audit_error) = store.reconcile_audit(args.task_id) {
        store
            .fail_execution(
                args.task_id,
                &lease.lease_id,
                "audit",
                &format!("failed to audit acquired execution lease: {audit_error}"),
            )
            .context("release execution lease after audit failure")?;
        let _reconciliation = store.reconcile_audit(args.task_id);
        return Err(audit_error.into());
    }
    execute_leased(store, args, &plan, backend.as_ref(), &lease)
}

fn execute_leased(
    store: &ControlStore,
    args: &ExecuteArgs,
    plan: &ExecutionPlan,
    backend: &dyn Sandbox,
    lease: &ExecutionLease,
) -> Result<()> {
    let control = StoreExecutionControl::new(store.clone(), args.task_id, lease.lease_id.clone());
    let report = match backend.execute_controlled(plan, &control) {
        Ok(report) => report,
        Err(error) => {
            store.fail_execution(
                args.task_id,
                &lease.lease_id,
                "execution",
                &error.to_string(),
            )?;
            store.reconcile_audit(args.task_id)?;
            return Err(error.into());
        }
    };
    if let Some(snapshot) = report.workspace_snapshot.clone() {
        store.record_workspace_snapshot(args.task_id, &lease.lease_id, &snapshot)?;
    } else if plan.transaction().is_some() {
        store.abort_workspace_transaction(
            args.task_id,
            &lease.lease_id,
            "execution ended before a workspace result could be captured",
        )?;
    }
    let artifacts = store.persist_artifacts(
        args.task_id,
        &lease.lease_id,
        &report.stdout,
        &report.stderr,
    )?;
    let outcome = ExecutionOutcome {
        backend: report.backend.clone(),
        termination: report.termination.clone(),
        exit_code: report.exit_code(),
        stdout_bytes: report.stdout_bytes,
        stderr_bytes: report.stderr_bytes,
        stdout_sha256: report.stdout_sha256.clone(),
        stderr_sha256: report.stderr_sha256.clone(),
        output_truncated: report.output_truncated,
        stdout_path: artifacts.stdout.path.clone(),
        stderr_path: artifacts.stderr.path.clone(),
        stdout_artifact_bytes: artifacts.stdout.bytes,
        stderr_artifact_bytes: artifacts.stderr.bytes,
        stdout_artifact_sha256: artifacts.stdout.sha256.clone(),
        stderr_artifact_sha256: artifacts.stderr.sha256.clone(),
        started_at: report.started_at,
        finished_at: report.finished_at,
    };
    let finished = store.finish_execution(args.task_id, &lease.lease_id, outcome)?;
    store.reconcile_audit(args.task_id)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "task_id": args.task_id,
                "status": finished.state.status,
                "outcome": finished.state.outcome,
            }))?
        );
    } else {
        std::io::stdout().write_all(&report.stdout)?;
        std::io::stderr().write_all(&report.stderr)?;
        if report.output_truncated {
            eprintln!("aghv: captured output was truncated at the configured limit");
        }
    }
    if !report.succeeded() {
        bail!("task failed: {:?}", report.termination);
    }
    Ok(())
}

fn cancel(store: &ControlStore, audit_path: &Path, args: &CancelArgs) -> Result<()> {
    store.reconcile_audit(args.task_id)?;
    let before = store.load(args.task_id)?;
    enforce_bound_evidence(&before, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    store.request_cancellation(args.task_id, &args.requested_by, &args.reason)?;
    store.reconcile_audit(args.task_id)?;
    let task = store.load(args.task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn recover(store: &ControlStore, audit_path: &Path, args: &RecoverArgs) -> Result<()> {
    if !args.yes {
        bail!("recover requires --yes and marks the task failed without retrying it");
    }
    store.reconcile_audit(args.task_id)?;
    let before = store.load(args.task_id)?;
    enforce_bound_evidence(&before, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    before
        .state
        .lease
        .as_ref()
        .context("task does not have an execution lease")?;
    recover_abandoned_execution(store, args)?;
    store.reconcile_audit(args.task_id)?;
    let task = store.load(args.task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn verify(store: &ControlStore, args: &VerifyArgs) -> Result<()> {
    if let Some(task_id) = args.task_id {
        println!(
            "{}",
            serde_json::to_string_pretty(&store.verify_task(task_id)?)?
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&store.verify_all()?)?);
    }
    Ok(())
}

fn diff(store: &ControlStore, task_id: TaskId) -> Result<()> {
    store.reconcile_audit(task_id)?;
    let task = store.load(task_id)?;
    let transaction = task
        .state
        .workspace_transaction
        .as_ref()
        .context("task is not transactional")?;
    let changeset = transaction
        .changeset
        .as_ref()
        .context("task has no captured workspace changes")?;
    println!("{}", serde_json::to_string_pretty(changeset)?);
    Ok(())
}

fn apply(store: &ControlStore, audit_path: &Path, args: &ApplyArgs) -> Result<()> {
    if !args.yes {
        bail!("workspace apply requires --yes after reviewing `aghv task diff`");
    }
    store.reconcile_audit(args.task_id)?;
    let before = store.load(args.task_id)?;
    enforce_bound_evidence(&before, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    store.begin_workspace_apply(args.task_id, args.recover)?;
    // The durable apply intent must reach the audit chain before source files
    // can be changed.
    store.reconcile_audit(args.task_id)?;
    store.complete_workspace_apply(args.task_id, args.recover)?;
    store.reconcile_audit(args.task_id)?;
    let task = store.load(args.task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn rollback(store: &ControlStore, audit_path: &Path, args: &ApplyArgs) -> Result<()> {
    if !args.yes {
        bail!("workspace rollback requires --yes");
    }
    store.reconcile_audit(args.task_id)?;
    let before = store.load(args.task_id)?;
    enforce_bound_evidence(&before, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    store.begin_workspace_rollback(args.task_id, args.recover)?;
    store.reconcile_audit(args.task_id)?;
    store.complete_workspace_rollback(args.task_id)?;
    store.reconcile_audit(args.task_id)?;
    let task = store.load(args.task_id)?;
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn replay(store: &ControlStore, audit_path: &Path, args: &ReplayArgs) -> Result<()> {
    store.reconcile_audit(args.task_id)?;
    let source = store.load(args.task_id)?;
    enforce_bound_evidence(&source, store.root(), audit_path)?;
    ensure_audit_ready(audit_path)?;
    let replay = store.replay_task(args.task_id, args.from_result)?;
    let task_id = replay.request.task.id;
    let audit_reconciliation = store.reconcile_audit(task_id)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "task": store.load(task_id)?,
            "audit_reconciliation": audit_reconciliation,
        }))?
    );
    Ok(())
}

fn snapshot(store: &ControlStore, snapshot_id: SnapshotId) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&store.snapshot_store().load(snapshot_id)?)?
    );
    Ok(())
}

fn snapshots(store: &ControlStore, task_id: TaskId) -> Result<()> {
    let task = store.load(task_id)?;
    let transaction = task
        .state
        .workspace_transaction
        .as_ref()
        .context("task is not transactional")?;
    let snapshot_store = store.snapshot_store();
    let mut snapshots = vec![snapshot_store.load(transaction.base_snapshot.id)?];
    if let Some(result) = &transaction.result_snapshot {
        snapshots.push(snapshot_store.load(result.id)?);
    }
    println!("{}", serde_json::to_string_pretty(&snapshots)?);
    Ok(())
}

fn recover_abandoned_execution(store: &ControlStore, args: &RecoverArgs) -> Result<PersistedTask> {
    match store.recover_execution(args.task_id, &args.recovered_by, &args.reason) {
        Ok(task) => Ok(task),
        Err(ControlError::WorkerStillActive { process_group, .. }) => {
            terminate_abandoned_process_group(process_group)?;
            let started = Instant::now();
            loop {
                match store.recover_execution(args.task_id, &args.recovered_by, &args.reason) {
                    Ok(task) => return Ok(task),
                    Err(ControlError::WorkerStillActive { .. })
                        if started.elapsed() < Duration::from_secs(2) =>
                    {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn terminate_abandoned_process_group(process_group: u32) -> Result<()> {
    let process_group = i32::try_from(process_group).context("worker process group is invalid")?;
    // SAFETY: recovery is explicit and the group was recorded by the supervised spawn hook.
    let result = unsafe { libc::kill(-process_group, libc::SIGKILL) };
    if result == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error).context("terminate abandoned worker process group");
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn terminate_abandoned_process_group(_process_group: u32) -> Result<()> {
    bail!("abandoned worker cleanup is not supported on this operating system")
}

fn wait_until_ready(store: &ControlStore, args: &ExecuteArgs) -> Result<()> {
    let started = Instant::now();
    let timeout = Duration::from_secs(args.wait_timeout_secs);
    loop {
        let task = store.load(args.task_id)?;
        match task.state.status {
            TaskStatus::Ready => return Ok(()),
            TaskStatus::AwaitingApproval if args.wait => {
                if started.elapsed() >= timeout {
                    bail!("timed out waiting for task approval after {timeout:?}");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            TaskStatus::AwaitingApproval => {
                return Err(ControlError::ApprovalRequired(args.task_id).into());
            }
            status => {
                return Err(ControlError::InvalidState {
                    task_id: args.task_id,
                    actual: status,
                    expected: "ready".to_owned(),
                }
                .into());
            }
        }
    }
}

fn preflight(
    prepared: &PreparedAdmission,
    backend_choice: BackendChoice,
) -> Result<Option<BackendSupport>> {
    let backend = make_backend(backend_choice)?;
    let plan = match &prepared.evaluation().decision {
        Decision::Deny { .. } => return Ok(None),
        Decision::Allow { .. }
            if matches!(
                prepared.requirements().backend,
                aghv_executor::BackendClass::UnsafeLocal
            ) =>
        {
            let approval = prepared.approve("preflight-only");
            prepared.clone().admit(Some(approval))?
        }
        Decision::Allow { .. } => prepared.clone().admit(None)?,
        Decision::RequireApproval { .. } => {
            let approval = prepared.approve("preflight-only");
            prepared.clone().admit(Some(approval))?
        }
    };
    Ok(Some(backend.support(&plan)))
}

fn make_backend(choice: BackendChoice) -> Result<Box<dyn Sandbox>> {
    Ok(match choice {
        BackendChoice::Secure => Box::new(LinuxSandbox::new(std::env::current_exe()?)),
        BackendChoice::UnsafeLocal => Box::new(UnsafeLocalProcessSandbox::acknowledged()),
    })
}

fn backend_choice(task: &PersistedTask) -> BackendChoice {
    match task.request.requirements.backend {
        aghv_executor::BackendClass::SecureLocal => BackendChoice::Secure,
        aghv_executor::BackendClass::UnsafeLocal => BackendChoice::UnsafeLocal,
    }
}

fn support_reasons(support: &BackendSupport) -> Vec<String> {
    let mut reasons = support.notes.clone();
    reasons.extend(
        support
            .unsupported_capabilities
            .iter()
            .map(|capability| format!("unsupported capability: {capability}")),
    );
    reasons.extend(support.unsupported_limits.iter().cloned());
    reasons.extend(support.plan_rejections.iter().cloned());
    reasons
}

fn security_level(support: &BackendSupport) -> &'static str {
    match support.security_level {
        aghv_sandbox::SecurityLevel::KernelEnforced => "kernel_enforced",
        aghv_sandbox::SecurityLevel::Unsafe => "unsafe",
        aghv_sandbox::SecurityLevel::Unavailable => "unavailable",
    }
}

fn reject_mutable_evidence_paths(
    control_root: &Path,
    audit_path: &Path,
    workspace: &Path,
) -> Result<()> {
    if control_root.starts_with(workspace) || workspace.starts_with(control_root) {
        bail!(
            "control store {} overlaps workspace {}; choose disjoint paths",
            control_root.display(),
            workspace.display()
        );
    }
    if audit_path.starts_with(workspace) {
        bail!(
            "audit log {} resolves inside workspace {}; choose a path outside the sandbox",
            audit_path.display(),
            workspace.display()
        );
    }
    Ok(())
}

fn enforce_bound_evidence(
    task: &PersistedTask,
    control_root: &Path,
    audit_path: &Path,
) -> Result<()> {
    if task.request.requirements.audit_log.as_deref() != Some(audit_path)
        || task.request.requirements.control_store.as_deref() != Some(control_root)
    {
        bail!(
            "task evidence paths are bound to audit {} and control store {}; use those exact paths",
            task.request
                .requirements
                .audit_log
                .as_deref()
                .map_or_else(|| "<none>".into(), |path| path.display().to_string()),
            task.request
                .requirements
                .control_store
                .as_deref()
                .map_or_else(|| "<none>".into(), |path| path.display().to_string())
        );
    }
    Ok(())
}

fn ensure_audit_ready(path: &Path) -> Result<()> {
    let log = FileAuditLog::open_wait(path, Duration::from_secs(5))?;
    log.verify()?;
    Ok(())
}

struct StoreExecutionControl {
    store: ControlStore,
    task_id: TaskId,
    lease_id: String,
    timing: Mutex<ControlTiming>,
}

struct ControlTiming {
    last_check: Instant,
    last_heartbeat: Instant,
}

impl StoreExecutionControl {
    fn new(store: ControlStore, task_id: TaskId, lease_id: String) -> Self {
        let now = Instant::now();
        Self {
            store,
            task_id,
            lease_id,
            timing: Mutex::new(ControlTiming {
                last_check: now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
                last_heartbeat: now,
            }),
        }
    }
}

impl ExecutionControl for StoreExecutionControl {
    fn started(&self, process_group: u32) -> std::result::Result<(), String> {
        self.store
            .record_worker_process_group(self.task_id, &self.lease_id, process_group)
            .map_err(|error| error.to_string())
    }

    fn checkpoint(&self) -> std::result::Result<ExecutionDirective, String> {
        let mut timing = self
            .timing
            .lock()
            .map_err(|_| "execution control timing lock was poisoned".to_owned())?;
        let now = Instant::now();
        if now.duration_since(timing.last_check) < Duration::from_millis(100) {
            return Ok(ExecutionDirective::Continue);
        }
        timing.last_check = now;
        if now.duration_since(timing.last_heartbeat) >= Duration::from_secs(1) {
            self.store
                .heartbeat(self.task_id, &self.lease_id)
                .map_err(|error| error.to_string())?;
            timing.last_heartbeat = now;
        }
        self.store
            .cancellation_requested(self.task_id, &self.lease_id)
            .map(|requested| {
                if requested {
                    ExecutionDirective::Cancel
                } else {
                    ExecutionDirective::Continue
                }
            })
            .map_err(|error| error.to_string())
    }
}
