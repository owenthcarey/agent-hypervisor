use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use aghv_audit::{AuditEvent, AuditRecord, FileAuditLog};
use aghv_core::{TaskId, TaskStatus, TerminationReason};
use aghv_executor::{PreparedAdmission, TransactionBinding};
use aghv_snapshot::{
    inspect_tree, Changeset, FileSnapshotStore, SnapshotError, SnapshotId, SnapshotRef,
};
use chrono::{TimeDelta, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::model::OUTBOX_CONTROL_SCHEMA_VERSION;
use crate::{
    ApprovalDecision, ApprovalEnvelope, ArtifactDescriptor, ArtifactManifest, CancellationRequest,
    ExecutionLease, ExecutionOutcome, LocalApprovalAuthority, PersistedTask, StoredRequest,
    TaskState, TaskSummary, WorkspaceTransactionStatus,
};

const REQUEST_FILE: &str = "request.json";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "lock";
const STDOUT_FILE: &str = "stdout.bin";
const STDERR_FILE: &str = "stderr.bin";

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("control-plane I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("control-plane serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("task {0} does not exist")]
    NotFound(TaskId),
    #[error("task {0} already exists")]
    AlreadyExists(TaskId),
    #[error("task {task_id} cannot transition from {from:?} to {to:?}")]
    InvalidTransition {
        task_id: TaskId,
        from: TaskStatus,
        to: TaskStatus,
    },
    #[error("task {task_id} is {actual:?}; expected {expected}")]
    InvalidState {
        task_id: TaskId,
        actual: TaskStatus,
        expected: String,
    },
    #[error("task {0} requires an authenticated approval")]
    ApprovalRequired(TaskId),
    #[error("approval for task {task_id} expired at {expires_at}")]
    ApprovalExpired {
        task_id: TaskId,
        expires_at: chrono::DateTime<Utc>,
    },
    #[error("invalid approval: {0}")]
    InvalidApproval(String),
    #[error("task {0} already has an active execution lease")]
    LeaseConflict(TaskId),
    #[error("execution lease does not match running task {0}")]
    LeaseMismatch(TaskId),
    #[error("task {task_id} still has a live executor process {holder_pid}")]
    LeaseStillActive { task_id: TaskId, holder_pid: u32 },
    #[error("task {task_id} still has a live worker process group {process_group}")]
    WorkerStillActive { task_id: TaskId, process_group: u32 },
    #[error("unsupported control-plane schema version {0}")]
    UnsupportedSchema(u32),
    #[error("control-plane integrity error: {0}")]
    Integrity(String),
    #[error("admission error: {0}")]
    Admission(String),
    #[error("audit reconciliation error: {0}")]
    Audit(#[from] aghv_audit::AuditError),
    #[error("task {0} has no bound audit log")]
    MissingAuditLog(TaskId),
    #[error(
        "workspace transaction for task {0} is partially applied; explicit recovery is required"
    )]
    WorkspaceRecoveryRequired(TaskId),
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
}

#[derive(Debug, Clone)]
pub struct BackendSelectionAudit {
    pub backend: String,
    pub plan_digest: String,
    pub security_level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReconciliation {
    pub task_id: TaskId,
    pub audit_path: PathBuf,
    pub total_events: usize,
    pub pending_before: usize,
    pub appended: usize,
    pub already_present: usize,
    pub audit_records: usize,
    pub audit_head_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskVerification {
    pub task_id: TaskId,
    pub request_digest: String,
    pub status: TaskStatus,
    pub control_schema_version: u32,
    pub state_revision: u64,
    pub audit_path: PathBuf,
    pub audit_events: usize,
    pub audit_records: usize,
    pub audit_head_hash: Option<String>,
    pub artifact_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_transaction: Option<WorkspaceTransactionStatus>,
}

#[derive(Debug, Clone)]
pub struct ControlStore {
    root: PathBuf,
    tasks: PathBuf,
    workspaces: PathBuf,
    snapshots: FileSnapshotStore,
    authority: LocalApprovalAuthority,
}

impl ControlStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ControlError> {
        let requested = path.as_ref();
        fs::create_dir_all(requested).map_err(|source| io_error(requested, source))?;
        secure_directory(requested)?;
        let root = fs::canonicalize(requested).map_err(|source| io_error(requested, source))?;
        let tasks = root.join("tasks");
        if fs::symlink_metadata(&tasks).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(ControlError::Integrity(format!(
                "control tasks directory {} may not be a symlink",
                tasks.display()
            )));
        }
        fs::create_dir_all(&tasks).map_err(|source| io_error(&tasks, source))?;
        secure_directory(&tasks)?;
        let workspaces = root.join("workspaces");
        if fs::symlink_metadata(&workspaces).is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err(ControlError::Integrity(format!(
                "transaction workspace directory {} may not be a symlink",
                workspaces.display()
            )));
        }
        fs::create_dir_all(&workspaces).map_err(|source| io_error(&workspaces, source))?;
        secure_directory(&workspaces)?;
        let snapshots = FileSnapshotStore::open(root.join("snapshots"))?;
        let authority = LocalApprovalAuthority::open(&root)?;
        Ok(Self {
            root,
            tasks,
            workspaces,
            snapshots,
            authority,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn approval_authority(&self) -> &LocalApprovalAuthority {
        &self.authority
    }

    pub fn snapshot_store(&self) -> &FileSnapshotStore {
        &self.snapshots
    }

    pub fn prepare_transaction(
        &self,
        task_id: TaskId,
        workspace: &Path,
    ) -> Result<TransactionBinding, ControlError> {
        let base = self
            .snapshots
            .capture(task_id, "workspace-base", workspace)?;
        self.transaction_binding(task_id, SnapshotRef::from(&base))
    }

    pub fn transaction_binding(
        &self,
        task_id: TaskId,
        base_snapshot: SnapshotRef,
    ) -> Result<TransactionBinding, ControlError> {
        self.snapshots.verify_ref(&base_snapshot)?;
        let work_directory = self.workspaces.join(task_id.to_string());
        match fs::symlink_metadata(&work_directory) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                if fs::read_dir(&work_directory)
                    .map_err(|source| io_error(&work_directory, source))?
                    .next()
                    .is_some()
                {
                    return Err(ControlError::Integrity(format!(
                        "transaction work directory {} is not empty",
                        work_directory.display()
                    )));
                }
            }
            Ok(_) => {
                return Err(ControlError::Integrity(format!(
                    "transaction work path {} is not a real directory",
                    work_directory.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&work_directory)
                    .map_err(|source| io_error(&work_directory, source))?;
                secure_directory(&work_directory)?;
                sync_directory(&self.workspaces)?;
            }
            Err(source) => return Err(io_error(&work_directory, source)),
        }
        Ok(TransactionBinding {
            snapshot_store: self.snapshots.root().to_path_buf(),
            base_snapshot,
            result_snapshot_id: SnapshotId::new(),
            work_directory,
        })
    }

    pub fn submit(&self, prepared: &PreparedAdmission) -> Result<PersistedTask, ControlError> {
        self.verify_new_transaction(prepared)?;
        let request = StoredRequest::from_prepared(prepared);
        let state = TaskState::new(&request);
        let task = PersistedTask { request, state };
        task.verify()?;

        let final_path = self.task_dir(task.request.task.id);
        if final_path.exists() {
            return Err(ControlError::AlreadyExists(task.request.task.id));
        }
        let staging = self
            .tasks
            .join(format!(".new-{}-{}", task.request.task.id, Uuid::new_v4()));
        fs::create_dir(&staging).map_err(|source| io_error(&staging, source))?;
        secure_directory(&staging)?;
        let result = (|| {
            write_json_new(&staging.join(REQUEST_FILE), &task.request)?;
            write_json_new(&staging.join(STATE_FILE), &task.state)?;
            create_lock_file(&staging.join(LOCK_FILE))?;
            sync_directory(&staging)?;
            fs::rename(&staging, &final_path).map_err(|source| {
                if source.kind() == std::io::ErrorKind::AlreadyExists {
                    ControlError::AlreadyExists(task.request.task.id)
                } else {
                    io_error(&final_path, source)
                }
            })?;
            sync_directory(&self.tasks)
        })();
        if result.is_err() {
            let _ignored = fs::remove_dir_all(&staging);
        }
        result?;
        Ok(task)
    }

    pub fn load(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::shared(&task_dir.join(LOCK_FILE))?;
        self.load_unlocked(task_id)
    }

    pub fn reconcile_audit(&self, task_id: TaskId) -> Result<AuditReconciliation, ControlError> {
        let pending_by_path = self.pending_events_by_audit()?;
        let task = self.load(task_id)?;
        let audit_path = task
            .request
            .requirements
            .audit_log
            .as_ref()
            .ok_or(ControlError::MissingAuditLog(task_id))?;
        let authorized_tail = pending_by_path.get(audit_path).cloned().unwrap_or_default();
        self.reconcile_audit_authorized(task_id, authorized_tail)
    }

    fn reconcile_audit_authorized(
        &self,
        task_id: TaskId,
        mut authorized_tail: Vec<(String, AuditEvent)>,
    ) -> Result<AuditReconciliation, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        let audit_path = task
            .request
            .requirements
            .audit_log
            .clone()
            .ok_or(ControlError::MissingAuditLog(task_id))?;
        let pending_before = task
            .state
            .audit_events
            .iter()
            .filter(|entry| entry.delivered_at.is_none())
            .count();
        let mut appended = 0;
        let mut already_present = 0;
        let pending_events: Vec<_> = task
            .state
            .audit_events
            .iter()
            .filter(|entry| entry.delivered_at.is_none())
            .map(|entry| (entry.event_id.clone(), entry.event.clone()))
            .collect();
        for pending in &pending_events {
            if !authorized_tail
                .iter()
                .any(|(event_id, _)| event_id == &pending.0)
            {
                authorized_tail.push(pending.clone());
            }
        }
        let mut log = FileAuditLog::open_reconcile_wait(
            &audit_path,
            &authorized_tail,
            Duration::from_secs(5),
        )?;
        verify_audit_entries(&task.state.audit_events, log.records())?;
        if pending_before > 0 {
            for entry in task
                .state
                .audit_events
                .iter_mut()
                .filter(|entry| entry.delivered_at.is_none())
            {
                let outcome = log.append_idempotent(&entry.event_id, entry.event.clone())?;
                if outcome.appended {
                    appended += 1;
                } else {
                    already_present += 1;
                }
                entry.delivered_at = Some(Utc::now());
                entry.record_sequence = Some(outcome.record.seq);
                entry.record_hash = Some(outcome.record.hash);
            }
            task.state.verify_for(&task.request)?;
            verify_audit_entries(&task.state.audit_events, log.records())?;
            self.save_state(&task.state)?;
        }
        Ok(AuditReconciliation {
            task_id,
            audit_path,
            total_events: task.state.audit_events.len(),
            pending_before,
            appended,
            already_present,
            audit_records: log.records().len(),
            audit_head_hash: log.records().last().map(|record| record.hash.clone()),
        })
    }

    pub fn reconcile_all_audits(&self) -> Result<Vec<AuditReconciliation>, ControlError> {
        let task_ids = self.task_ids()?;
        let pending_by_path = self.pending_events_by_audit()?;
        let mut reconciled = Vec::with_capacity(task_ids.len());
        for task_id in task_ids {
            let task = self.load(task_id)?;
            let audit_path = task
                .request
                .requirements
                .audit_log
                .as_ref()
                .ok_or(ControlError::MissingAuditLog(task_id))?;
            reconciled.push(self.reconcile_audit_authorized(
                task_id,
                pending_by_path.get(audit_path).cloned().unwrap_or_default(),
            )?);
        }
        Ok(reconciled)
    }

    fn pending_events_by_audit(
        &self,
    ) -> Result<std::collections::BTreeMap<PathBuf, Vec<(String, AuditEvent)>>, ControlError> {
        let mut pending = std::collections::BTreeMap::<PathBuf, Vec<_>>::new();
        for task_id in self.task_ids()? {
            let task = self.load(task_id)?;
            let Some(audit_path) = task.request.requirements.audit_log else {
                continue;
            };
            pending.entry(audit_path).or_default().extend(
                task.state
                    .audit_events
                    .into_iter()
                    .filter(|entry| entry.delivered_at.is_none())
                    .map(|entry| (entry.event_id, entry.event)),
            );
        }
        Ok(pending)
    }

    pub fn verify_task(&self, task_id: TaskId) -> Result<TaskVerification, ControlError> {
        let reconciliation = self.reconcile_audit(task_id)?;
        let task = self.load(task_id)?;
        let audit_path = task
            .request
            .requirements
            .audit_log
            .clone()
            .ok_or(ControlError::MissingAuditLog(task_id))?;
        let artifact_bytes = task.state.artifacts.as_ref().map_or(0, |manifest| {
            manifest.stdout.bytes.saturating_add(manifest.stderr.bytes)
        });
        Ok(TaskVerification {
            task_id,
            request_digest: task.request.request_digest,
            status: task.state.status,
            control_schema_version: task.state.schema_version,
            state_revision: task.state.revision,
            audit_path,
            audit_events: task.state.audit_events.len(),
            audit_records: reconciliation.audit_records,
            audit_head_hash: reconciliation.audit_head_hash,
            artifact_bytes,
            workspace_transaction: task
                .state
                .workspace_transaction
                .as_ref()
                .map(|transaction| transaction.status),
        })
    }

    pub fn verify_all(&self) -> Result<Vec<TaskVerification>, ControlError> {
        self.task_ids()?
            .into_iter()
            .map(|task_id| self.verify_task(task_id))
            .collect()
    }

    pub fn list(&self) -> Result<Vec<TaskSummary>, ControlError> {
        self.task_ids()?
            .into_iter()
            .map(|id| self.load(id).map(|task| TaskSummary::from(&task)))
            .collect()
    }

    fn task_ids(&self) -> Result<Vec<TaskId>, ControlError> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.tasks).map_err(|source| io_error(&self.tasks, source))? {
            let entry = entry.map_err(|source| io_error(&self.tasks, source))?;
            if !entry
                .file_type()
                .map_err(|source| io_error(&entry.path(), source))?
                .is_dir()
            {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(id) = TaskId::from_str(name) {
                    ids.push(id);
                }
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn resolve_approval(
        &self,
        task_id: TaskId,
        decision: ApprovalDecision,
        approver: &str,
        reason: &str,
        valid_for: TimeDelta,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |request, state| {
            if state.status != TaskStatus::AwaitingApproval {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "awaiting_approval".into(),
                });
            }
            let approval = self.authority.resolve(
                task_id,
                &request.request_digest,
                decision,
                approver,
                reason,
                valid_for,
            )?;
            self.authority.verify(&approval)?;
            state.queue_audit(AuditEvent::ApprovalResolved {
                task_id,
                approved: decision == ApprovalDecision::Approved,
                approver: approval.approver.clone(),
                request_digest: approval.request_digest.clone(),
                expires_at: (decision == ApprovalDecision::Approved).then_some(approval.expires_at),
                reason: Some(approval.reason.clone()),
            });
            state.approval = Some(approval);
            match decision {
                ApprovalDecision::Approved => {
                    state.transition(TaskStatus::Ready, approver, "approval granted")?;
                }
                ApprovalDecision::Rejected => {
                    state.transition(TaskStatus::Cancelled, approver, "approval rejected")?;
                }
            }
            Ok(())
        })
    }

    pub fn acquire_execution(
        &self,
        task_id: TaskId,
        selection: &BackendSelectionAudit,
    ) -> Result<ExecutionLease, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if task.state.status == TaskStatus::Running || task.state.lease.is_some() {
            return Err(ControlError::LeaseConflict(task_id));
        }
        if task.state.status != TaskStatus::Ready {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "ready".into(),
            });
        }
        Self::verify_transaction_ready(&task)?;
        if task.request.requires_approval() {
            let approval = task
                .state
                .approval
                .as_ref()
                .ok_or(ControlError::ApprovalRequired(task_id))?;
            self.verify_approval(&task.request, approval)?;
            if approval.is_expired(Utc::now()) {
                let expires_at = approval.expires_at;
                task.state.approval = None;
                task.state.transition(
                    TaskStatus::AwaitingApproval,
                    "control-plane",
                    "approval expired before execution",
                )?;
                self.save_state(&task.state)?;
                return Err(ControlError::ApprovalExpired {
                    task_id,
                    expires_at,
                });
            }
        }
        let now = Utc::now();
        let lease = ExecutionLease {
            lease_id: Uuid::new_v4().to_string(),
            holder_pid: std::process::id(),
            holder_process_identity: process_identity(std::process::id()),
            worker_process_group: None,
            worker_process_identity: None,
            acquired_at: now,
            heartbeat_at: now,
        };
        task.state.queue_audit(AuditEvent::BackendSelected {
            task_id,
            backend: selection.backend.clone(),
            plan_digest: selection.plan_digest.clone(),
            security_level: selection.security_level.clone(),
        });
        task.state.queue_audit(AuditEvent::ExecutionLeaseAcquired {
            task_id,
            lease_id: lease.lease_id.clone(),
            holder_pid: lease.holder_pid,
        });
        task.state.lease = Some(lease.clone());
        task.state
            .transition(TaskStatus::Running, "executor", "execution lease acquired")?;
        self.save_state(&task.state)?;
        Ok(lease)
    }

    pub fn record_worker_process_group(
        &self,
        task_id: TaskId,
        lease_id: &str,
        process_group: u32,
    ) -> Result<(), ControlError> {
        if process_group == 0 {
            return Err(ControlError::Integrity(
                "worker process group must not be zero".into(),
            ));
        }
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let lease = state
                .lease
                .as_mut()
                .ok_or(ControlError::LeaseMismatch(task_id))?;
            match lease.worker_process_group {
                Some(recorded) if recorded != process_group => {
                    return Err(ControlError::Integrity(format!(
                        "execution lease already records worker process group {recorded}"
                    )));
                }
                Some(_) => {}
                None => {
                    lease.worker_process_group = Some(process_group);
                    lease.worker_process_identity = process_identity(process_group);
                }
            }
            state.updated_at = Utc::now();
            Ok(())
        })?;
        Ok(())
    }

    /// Validate the current execution authorization without acquiring a lease.
    /// Expired approvals are durably demoted back to awaiting approval.
    pub fn ensure_ready(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if task.state.status != TaskStatus::Ready {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "ready".into(),
            });
        }
        if task.request.requires_approval() {
            let approval = task
                .state
                .approval
                .as_ref()
                .ok_or(ControlError::ApprovalRequired(task_id))?;
            self.verify_approval(&task.request, approval)?;
            if approval.is_expired(Utc::now()) {
                let expires_at = approval.expires_at;
                task.state.approval = None;
                task.state.transition(
                    TaskStatus::AwaitingApproval,
                    "control-plane",
                    "approval expired before execution",
                )?;
                self.save_state(&task.state)?;
                return Err(ControlError::ApprovalExpired {
                    task_id,
                    expires_at,
                });
            }
        }
        Ok(task)
    }

    pub fn heartbeat(&self, task_id: TaskId, lease_id: &str) -> Result<(), ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let now = Utc::now();
            state
                .lease
                .as_mut()
                .ok_or(ControlError::LeaseMismatch(task_id))?
                .heartbeat_at = now;
            state.updated_at = now;
            Ok(())
        })?;
        Ok(())
    }

    pub fn request_cancellation(
        &self,
        task_id: TaskId,
        requested_by: &str,
        reason: &str,
    ) -> Result<PersistedTask, ControlError> {
        if requested_by.trim().is_empty() || reason.trim().is_empty() {
            return Err(ControlError::Integrity(
                "cancellation actor and reason must not be empty".into(),
            ));
        }
        self.update(task_id, |_request, state| {
            if state.status.is_terminal() {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "a non-terminal state".into(),
                });
            }
            state.cancellation = Some(CancellationRequest {
                requested_at: Utc::now(),
                requested_by: requested_by.trim().into(),
                reason: reason.trim().into(),
            });
            state.queue_audit(AuditEvent::CancellationRequested {
                task_id,
                requested_by: requested_by.trim().into(),
                reason: reason.trim().into(),
            });
            if state.status == TaskStatus::Running {
                note_state(
                    state,
                    requested_by,
                    format!("cancellation requested: {reason}"),
                );
            } else {
                state.transition(TaskStatus::Cancelled, requested_by, reason)?;
            }
            Ok(())
        })
    }

    pub fn cancellation_requested(
        &self,
        task_id: TaskId,
        lease_id: &str,
    ) -> Result<bool, ControlError> {
        let task = self.load(task_id)?;
        verify_lease(&task.state, task_id, lease_id)?;
        Ok(task.state.cancellation.is_some())
    }

    pub fn persist_artifacts(
        &self,
        task_id: TaskId,
        lease_id: &str,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<ArtifactManifest, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        verify_lease(&task.state, task_id, lease_id)?;
        let stdout_path = task_dir.join(STDOUT_FILE);
        let stderr_path = task_dir.join(STDERR_FILE);
        atomic_write(&stdout_path, stdout)?;
        atomic_write(&stderr_path, stderr)?;
        let manifest = ArtifactManifest {
            recorded_at: Utc::now(),
            stdout: artifact_descriptor(stdout_path, stdout),
            stderr: artifact_descriptor(stderr_path, stderr),
        };
        task.state.artifacts = Some(manifest.clone());
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(manifest)
    }

    pub fn record_workspace_snapshot(
        &self,
        task_id: TaskId,
        lease_id: &str,
        result: &SnapshotRef,
    ) -> Result<Changeset, ControlError> {
        let task = self.load(task_id)?;
        verify_lease(&task.state, task_id, lease_id)?;
        let binding = task
            .request
            .requirements
            .transaction
            .as_ref()
            .ok_or_else(|| ControlError::Integrity("task is not transactional".into()))?;
        if result.id != binding.result_snapshot_id {
            return Err(ControlError::Integrity(
                "execution returned an unexpected workspace snapshot".into(),
            ));
        }
        let store = FileSnapshotStore::open(&binding.snapshot_store)?;
        let snapshot = store.verify_ref(result)?;
        if snapshot.task_id != task_id {
            return Err(ControlError::Integrity(
                "workspace result snapshot belongs to another task".into(),
            ));
        }
        let changeset = store.diff(&binding.base_snapshot, result)?;
        let persisted = changeset.clone();
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let transaction = state.workspace_transaction.as_mut().ok_or_else(|| {
                ControlError::Integrity("transactional task has no workspace state".into())
            })?;
            if transaction.status != WorkspaceTransactionStatus::Prepared {
                return Err(ControlError::Integrity(
                    "workspace result can only be captured once".into(),
                ));
            }
            transaction.result_snapshot = Some(result.clone());
            transaction.changeset = Some(persisted.clone());
            transaction.status = WorkspaceTransactionStatus::ChangesCaptured;
            state.queue_audit(AuditEvent::WorkspaceChangesCaptured {
                task_id,
                base_snapshot_id: persisted.base.id,
                result_snapshot_id: persisted.result.id,
                result_root_digest: persisted.result.root_digest.clone(),
                changeset_digest: persisted.digest.clone(),
                summary: persisted.summary.clone(),
            });
            Ok(())
        })?;
        Ok(changeset)
    }

    pub fn abort_workspace_transaction(
        &self,
        task_id: TaskId,
        lease_id: &str,
        reason: &str,
    ) -> Result<(), ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let Some(transaction) = state.workspace_transaction.as_mut() else {
                return Ok(());
            };
            if transaction.status == WorkspaceTransactionStatus::Prepared {
                transaction.status = WorkspaceTransactionStatus::Aborted;
                transaction.resolved_at = Some(Utc::now());
                state.queue_audit(AuditEvent::WorkspaceTransactionAborted {
                    task_id,
                    reason: reason.to_owned(),
                });
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn finish_execution(
        &self,
        task_id: TaskId,
        lease_id: &str,
        outcome: ExecutionOutcome,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            if state
                .workspace_transaction
                .as_ref()
                .is_some_and(|transaction| {
                    transaction.status == WorkspaceTransactionStatus::Prepared
                })
            {
                return Err(ControlError::Integrity(
                    "transactional execution must capture or abort its workspace before finishing"
                        .into(),
                ));
            }
            let artifacts = state.artifacts.as_ref().ok_or_else(|| {
                ControlError::Integrity("execution cannot finish without artifact manifest".into())
            })?;
            verify_outcome_artifacts(&outcome, artifacts)?;
            let next = match outcome.termination {
                TerminationReason::Exit(0) => TaskStatus::Completed,
                TerminationReason::Cancelled => TaskStatus::Cancelled,
                _ => TaskStatus::Failed,
            };
            state.queue_audit(AuditEvent::TaskFinished {
                task_id,
                exit_code: outcome.exit_code,
                termination: outcome.termination.clone(),
                stdout_bytes: outcome.stdout_bytes,
                stderr_bytes: outcome.stderr_bytes,
                stdout_sha256: outcome.stdout_sha256.clone(),
                stderr_sha256: outcome.stderr_sha256.clone(),
                output_truncated: outcome.output_truncated,
            });
            state.outcome = Some(outcome);
            state.lease = None;
            state.transition(next, "executor", "execution finished")?;
            Ok(())
        })
    }

    pub fn fail_execution(
        &self,
        task_id: TaskId,
        lease_id: &str,
        stage: &str,
        error: &str,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            if let Some(transaction) = state.workspace_transaction.as_mut() {
                if transaction.status == WorkspaceTransactionStatus::Prepared {
                    transaction.status = WorkspaceTransactionStatus::Aborted;
                    transaction.resolved_at = Some(Utc::now());
                    state.queue_audit(AuditEvent::WorkspaceTransactionAborted {
                        task_id,
                        reason: error.to_owned(),
                    });
                }
            }
            state.queue_audit(AuditEvent::TaskFailed {
                task_id,
                stage: stage.to_owned(),
                error: error.to_owned(),
            });
            state.last_error = Some(error.to_owned());
            state.lease = None;
            state.transition(TaskStatus::Failed, "executor", "execution failed")?;
            Ok(())
        })
    }

    pub fn begin_workspace_apply(
        &self,
        task_id: TaskId,
        recover: bool,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if !task.state.status.is_terminal() {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "a terminal task with captured workspace changes".into(),
            });
        }
        let transaction = task.state.workspace_transaction.as_mut().ok_or_else(|| {
            ControlError::Integrity("task does not have a workspace transaction".into())
        })?;
        let mut apply_event = None;
        match transaction.status {
            WorkspaceTransactionStatus::ChangesCaptured => {
                let current = inspect_tree(task.request.workspace())?;
                if current.root_digest != transaction.base_snapshot.root_digest {
                    return Err(SnapshotError::WorkspaceConflict {
                        expected: transaction.base_snapshot.root_digest.clone(),
                        actual: current.root_digest,
                    }
                    .into());
                }
                let changeset = transaction.changeset.as_ref().ok_or_else(|| {
                    ControlError::Integrity("captured transaction has no changeset".into())
                })?;
                transaction.status = WorkspaceTransactionStatus::Applying;
                transaction.apply_started_at = Some(Utc::now());
                apply_event = Some(AuditEvent::WorkspaceApplyStarted {
                    task_id,
                    changeset_digest: changeset.digest.clone(),
                    expected_root_digest: transaction.base_snapshot.root_digest.clone(),
                });
            }
            WorkspaceTransactionStatus::Applying if recover => {}
            WorkspaceTransactionStatus::Applying => {
                return Err(ControlError::WorkspaceRecoveryRequired(task_id));
            }
            _ => {
                return Err(ControlError::Integrity(format!(
                    "workspace transaction cannot be applied from {:?}",
                    transaction.status
                )));
            }
        }
        if let Some(event) = apply_event {
            task.state.queue_audit(event);
            task.state.verify_for(&task.request)?;
            self.save_state(&task.state)?;
        }
        Ok(task)
    }

    pub fn complete_workspace_apply(
        &self,
        task_id: TaskId,
        recover: bool,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        let binding = task
            .request
            .requirements
            .transaction
            .as_ref()
            .ok_or_else(|| ControlError::Integrity("task is not transactional".into()))?;
        let transaction = task.state.workspace_transaction.as_mut().ok_or_else(|| {
            ControlError::Integrity("task has no workspace transaction state".into())
        })?;
        if transaction.status != WorkspaceTransactionStatus::Applying {
            return Err(ControlError::Integrity(
                "workspace apply has not been started".into(),
            ));
        }
        if !task.state.audit_events.iter().rev().any(|entry| {
            entry.delivered_at.is_some()
                && matches!(entry.event, AuditEvent::WorkspaceApplyStarted { .. })
        }) {
            return Err(ControlError::Integrity(
                "workspace apply intent has not reached the durable audit log".into(),
            ));
        }
        let result = transaction.result_snapshot.clone().ok_or_else(|| {
            ControlError::Integrity("workspace apply has no result snapshot".into())
        })?;
        let store = FileSnapshotStore::open(&binding.snapshot_store)?;
        let current = inspect_tree(task.request.workspace())?;
        if current.root_digest != result.root_digest {
            let expected = if current.root_digest == transaction.base_snapshot.root_digest {
                Some(transaction.base_snapshot.root_digest.as_str())
            } else if recover {
                None
            } else {
                return Err(ControlError::WorkspaceRecoveryRequired(task_id));
            };
            store.reconcile(&result, task.request.workspace(), expected)?;
        }
        transaction.status = WorkspaceTransactionStatus::Applied;
        transaction.resolved_at = Some(Utc::now());
        task.state.queue_audit(AuditEvent::WorkspaceApplied {
            task_id,
            snapshot_id: result.id,
            root_digest: result.root_digest,
        });
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(task)
    }

    pub fn begin_workspace_rollback(
        &self,
        task_id: TaskId,
        recover: bool,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if !task.state.status.is_terminal() {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "a terminal transactional task".into(),
            });
        }
        let transaction = task.state.workspace_transaction.as_mut().ok_or_else(|| {
            ControlError::Integrity("task has no workspace transaction state".into())
        })?;
        match transaction.status {
            WorkspaceTransactionStatus::Prepared
            | WorkspaceTransactionStatus::ChangesCaptured
            | WorkspaceTransactionStatus::Aborted => {
                transaction.rollback_restores_source = false;
                transaction.rollback_expected_digest = None;
            }
            WorkspaceTransactionStatus::Applying if recover => {
                transaction.rollback_restores_source = true;
                transaction.rollback_expected_digest = None;
            }
            WorkspaceTransactionStatus::Applied => {
                let result = transaction.result_snapshot.as_ref().ok_or_else(|| {
                    ControlError::Integrity("applied transaction has no result snapshot".into())
                })?;
                let current = inspect_tree(task.request.workspace())?;
                if current.root_digest != result.root_digest {
                    return Err(SnapshotError::WorkspaceConflict {
                        expected: result.root_digest.clone(),
                        actual: current.root_digest,
                    }
                    .into());
                }
                transaction.rollback_restores_source = true;
                transaction.rollback_expected_digest = Some(result.root_digest.clone());
            }
            WorkspaceTransactionStatus::RollingBack if recover => {
                // The first rollback attempt verified the complete result tree
                // before recording its durable intent. A crash may leave the
                // source partially reconciled, so explicit recovery resumes
                // idempotently without requiring that now-impossible digest.
                transaction.rollback_expected_digest = None;
                task.state.verify_for(&task.request)?;
                self.save_state(&task.state)?;
                return Ok(task);
            }
            WorkspaceTransactionStatus::Applying | WorkspaceTransactionStatus::RollingBack => {
                return Err(ControlError::WorkspaceRecoveryRequired(task_id));
            }
            WorkspaceTransactionStatus::RolledBack => {
                return Err(ControlError::Integrity(
                    "workspace transaction is already rolled back".into(),
                ));
            }
        }
        let base_snapshot = transaction.base_snapshot.clone();
        let expected_root_digest = transaction.rollback_expected_digest.clone();
        transaction.status = WorkspaceTransactionStatus::RollingBack;
        task.state
            .queue_audit(AuditEvent::WorkspaceRollbackStarted {
                task_id,
                base_snapshot_id: base_snapshot.id,
                expected_root_digest,
            });
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(task)
    }

    pub fn complete_workspace_rollback(
        &self,
        task_id: TaskId,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        let binding = task
            .request
            .requirements
            .transaction
            .as_ref()
            .ok_or_else(|| ControlError::Integrity("task is not transactional".into()))?;
        let transaction = task.state.workspace_transaction.as_mut().ok_or_else(|| {
            ControlError::Integrity("task has no workspace transaction state".into())
        })?;
        if transaction.status != WorkspaceTransactionStatus::RollingBack {
            return Err(ControlError::Integrity(
                "workspace rollback has not been started".into(),
            ));
        }
        if !task.state.audit_events.iter().rev().any(|entry| {
            entry.delivered_at.is_some()
                && matches!(entry.event, AuditEvent::WorkspaceRollbackStarted { .. })
        }) {
            return Err(ControlError::Integrity(
                "workspace rollback intent has not reached the durable audit log".into(),
            ));
        }
        let base_snapshot = transaction.base_snapshot.clone();
        let restored_source = transaction.rollback_restores_source;
        if restored_source {
            let current = inspect_tree(task.request.workspace())?;
            if current.root_digest != base_snapshot.root_digest {
                FileSnapshotStore::open(&binding.snapshot_store)?.reconcile(
                    &base_snapshot,
                    task.request.workspace(),
                    transaction.rollback_expected_digest.as_deref(),
                )?;
            }
        }
        transaction.status = WorkspaceTransactionStatus::RolledBack;
        transaction.resolved_at = Some(Utc::now());
        task.state.queue_audit(AuditEvent::WorkspaceRolledBack {
            task_id,
            snapshot_id: base_snapshot.id,
            root_digest: base_snapshot.root_digest,
            restored_source,
        });
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(task)
    }

    pub fn replay_task(
        &self,
        source_task_id: TaskId,
        from_result: bool,
    ) -> Result<PersistedTask, ControlError> {
        let source = self.load(source_task_id)?;
        let transaction = source.state.workspace_transaction.as_ref().ok_or_else(|| {
            ControlError::Integrity("only transactional tasks can be replayed".into())
        })?;
        let base = if from_result {
            transaction.result_snapshot.clone().ok_or_else(|| {
                ControlError::Integrity("task has no captured result snapshot".into())
            })?
        } else {
            transaction.base_snapshot.clone()
        };
        let mut spec = source.request.task.clone();
        spec.id = TaskId::new();
        spec.created_at = Utc::now();
        spec.metadata
            .insert("aghv.replay.source_task".into(), source_task_id.to_string());
        let binding = self.transaction_binding(spec.id, base)?;
        let mut requirements = source.request.requirements.clone();
        requirements.transaction = Some(Box::new(binding));
        let prepared = PreparedAdmission::prepare_with_requirements(
            spec,
            source.request.policy,
            &source.request.workspace,
            requirements,
        )?;
        self.submit(&prepared)
    }

    /// Resolve a lease left behind by a crashed executor. This never retries
    /// the task automatically because it may already have produced effects.
    pub fn recover_execution(
        &self,
        task_id: TaskId,
        actor: &str,
        reason: &str,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            if state.status != TaskStatus::Running || state.lease.is_none() {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "running with an execution lease".into(),
                });
            }
            let holder_pid = state
                .lease
                .as_ref()
                .ok_or(ControlError::LeaseMismatch(task_id))?
                .holder_pid;
            let holder_identity = state
                .lease
                .as_ref()
                .and_then(|lease| lease.holder_process_identity.as_deref());
            if process_is_alive(holder_pid, holder_identity) {
                return Err(ControlError::LeaseStillActive {
                    task_id,
                    holder_pid,
                });
            }
            if let Some(process_group) = state
                .lease
                .as_ref()
                .and_then(|lease| lease.worker_process_group)
            {
                let worker_identity = state
                    .lease
                    .as_ref()
                    .and_then(|lease| lease.worker_process_identity.as_deref());
                if process_group_is_alive(process_group, worker_identity) {
                    return Err(ControlError::WorkerStillActive {
                        task_id,
                        process_group,
                    });
                }
            }
            let previous_lease_id = state
                .lease
                .as_ref()
                .ok_or(ControlError::LeaseMismatch(task_id))?
                .lease_id
                .clone();
            if let Some(transaction) = state.workspace_transaction.as_mut() {
                if transaction.status == WorkspaceTransactionStatus::Prepared {
                    transaction.status = WorkspaceTransactionStatus::Aborted;
                    transaction.resolved_at = Some(Utc::now());
                    state.queue_audit(AuditEvent::WorkspaceTransactionAborted {
                        task_id,
                        reason: reason.to_owned(),
                    });
                }
            }
            state.queue_audit(AuditEvent::ExecutionRecovered {
                task_id,
                previous_lease_id,
                recovered_by: actor.to_owned(),
                reason: reason.to_owned(),
            });
            state.last_error = Some(format!("recovered abandoned lease: {reason}"));
            state.lease = None;
            state.transition(TaskStatus::Failed, actor, reason)?;
            Ok(())
        })
    }

    pub fn verify_approval(
        &self,
        request: &StoredRequest,
        approval: &ApprovalEnvelope,
    ) -> Result<(), ControlError> {
        self.verify_approval_binding(request, approval)?;
        if approval.decision != ApprovalDecision::Approved {
            return Err(ControlError::InvalidApproval(
                "approval envelope does not grant execution".into(),
            ));
        }
        Ok(())
    }

    fn verify_approval_binding(
        &self,
        request: &StoredRequest,
        approval: &ApprovalEnvelope,
    ) -> Result<(), ControlError> {
        self.authority.verify(approval)?;
        if approval.task_id != request.task.id || approval.request_digest != request.request_digest
        {
            return Err(ControlError::InvalidApproval(
                "approval does not resolve this exact request".into(),
            ));
        }
        Ok(())
    }

    fn update(
        &self,
        task_id: TaskId,
        update: impl FnOnce(&StoredRequest, &mut TaskState) -> Result<(), ControlError>,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        update(&task.request, &mut task.state)?;
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(task)
    }

    fn load_unlocked(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let directory = self.require_task_dir(task_id)?;
        let request = read_json(&directory.join(REQUEST_FILE))?;
        let state = read_json(&directory.join(STATE_FILE))?;
        let task = PersistedTask { request, state };
        task.verify()?;
        if let Some(approval) = &task.state.approval {
            self.verify_approval_binding(&task.request, approval)?;
        }
        if let Some(manifest) = &task.state.artifacts {
            verify_artifact_manifest(&directory, manifest)?;
            if let Some(outcome) = &task.state.outcome {
                verify_outcome_artifacts(outcome, manifest)?;
            }
        } else if task.state.outcome.is_some()
            && task.state.schema_version >= OUTBOX_CONTROL_SCHEMA_VERSION
        {
            return Err(ControlError::Integrity(
                "completed task has no artifact manifest".into(),
            ));
        }
        verify_workspace_artifacts(&task)?;
        Ok(task)
    }

    fn save_state(&self, state: &TaskState) -> Result<(), ControlError> {
        let directory = self.require_task_dir(state.task_id)?;
        atomic_write_json(&directory.join(STATE_FILE), state)
    }

    fn task_dir(&self, task_id: TaskId) -> PathBuf {
        self.tasks.join(task_id.to_string())
    }

    fn require_task_dir(&self, task_id: TaskId) -> Result<PathBuf, ControlError> {
        let path = self.task_dir(task_id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ControlError::Integrity(format!(
                    "task directory {} may not be a symlink",
                    path.display()
                )));
            }
            Ok(_) => {
                return Err(ControlError::Integrity(format!(
                    "task path {} is not a directory",
                    path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ControlError::NotFound(task_id));
            }
            Err(source) => return Err(io_error(&path, source)),
        }
        Ok(path)
    }

    fn verify_new_transaction(&self, prepared: &PreparedAdmission) -> Result<(), ControlError> {
        let Some(transaction) = prepared.transaction() else {
            return Ok(());
        };
        if transaction.snapshot_store != self.snapshots.root() {
            return Err(ControlError::Integrity(
                "transaction snapshot store is not owned by this control store".into(),
            ));
        }
        let expected_work_directory = self.workspaces.join(prepared.task().id.to_string());
        if transaction.work_directory != expected_work_directory {
            return Err(ControlError::Integrity(
                "transaction work directory is not bound to its task in this control store".into(),
            ));
        }
        match self.snapshots.load(transaction.result_snapshot_id) {
            Err(SnapshotError::NotFound(_)) => {}
            Ok(_) => {
                return Err(ControlError::Integrity(
                    "transaction result snapshot already exists".into(),
                ));
            }
            Err(error) => return Err(error.into()),
        }
        ensure_empty_real_directory(&transaction.work_directory)
    }

    fn verify_transaction_ready(task: &PersistedTask) -> Result<(), ControlError> {
        let Some(binding) = task.request.requirements.transaction.as_ref() else {
            return Ok(());
        };
        let transaction = task
            .state
            .workspace_transaction
            .as_ref()
            .ok_or_else(|| ControlError::Integrity("transactional task has no state".into()))?;
        if transaction.status != WorkspaceTransactionStatus::Prepared {
            return Err(ControlError::InvalidState {
                task_id: task.request.task.id,
                actual: task.state.status,
                expected: "a prepared workspace transaction".into(),
            });
        }
        let store = FileSnapshotStore::open(&binding.snapshot_store)?;
        match store.load(binding.result_snapshot_id) {
            Err(SnapshotError::NotFound(_)) => {}
            Ok(_) => {
                return Err(ControlError::Integrity(
                    "transaction result snapshot exists before execution".into(),
                ));
            }
            Err(error) => return Err(error.into()),
        }
        ensure_empty_real_directory(&binding.work_directory)
    }
}

fn verify_audit_entries(
    expected_entries: &[crate::DurableAuditEntry],
    records: &[AuditRecord],
) -> Result<(), ControlError> {
    let records_by_id: std::collections::BTreeMap<&str, _> = records
        .iter()
        .filter(|record| !record.event_id.is_empty())
        .map(|record| (record.event_id.as_str(), record))
        .collect();
    for expected in expected_entries {
        if expected.delivered_at.is_none() {
            continue;
        }
        let record = records_by_id
            .get(expected.event_id.as_str())
            .copied()
            .ok_or_else(|| {
                ControlError::Integrity(format!(
                    "audit log is missing durable event {}",
                    expected.event_id
                ))
            })?;
        if record.event != expected.event
            || Some(record.seq) != expected.record_sequence
            || Some(record.hash.as_str()) != expected.record_hash.as_deref()
        {
            return Err(ControlError::Integrity(format!(
                "audit record {} does not match durable task state",
                expected.event_id
            )));
        }
    }
    Ok(())
}

fn verify_workspace_artifacts(task: &PersistedTask) -> Result<(), ControlError> {
    let Some(binding) = task.request.requirements.transaction.as_ref() else {
        return Ok(());
    };
    let transaction = task.state.workspace_transaction.as_ref().ok_or_else(|| {
        ControlError::Integrity("transactional request has no durable workspace state".into())
    })?;
    let store = FileSnapshotStore::open(&binding.snapshot_store)?;
    store.verify_ref(&transaction.base_snapshot)?;
    if let Some(result) = &transaction.result_snapshot {
        store.verify_ref(result)?;
        let expected = store.diff(&transaction.base_snapshot, result)?;
        if transaction.changeset.as_ref() != Some(&expected) {
            return Err(ControlError::Integrity(
                "durable workspace changeset does not match snapshot contents".into(),
            ));
        }
    }
    Ok(())
}

fn ensure_empty_real_directory(path: &Path) -> Result<(), ControlError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| io_error(path, source))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ControlError::Integrity(format!(
            "transaction work path {} is not a real directory",
            path.display()
        )));
    }
    if fs::read_dir(path)
        .map_err(|source| io_error(path, source))?
        .next()
        .is_some()
    {
        return Err(ControlError::Integrity(format!(
            "transaction work directory {} is not empty",
            path.display()
        )));
    }
    Ok(())
}

fn artifact_descriptor(path: PathBuf, bytes: &[u8]) -> ArtifactDescriptor {
    ArtifactDescriptor {
        path,
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        sha256: hex_encode(&Sha256::digest(bytes)),
    }
}

fn verify_artifact_manifest(
    task_directory: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), ControlError> {
    for (name, descriptor, expected_path) in [
        ("stdout", &manifest.stdout, task_directory.join(STDOUT_FILE)),
        ("stderr", &manifest.stderr, task_directory.join(STDERR_FILE)),
    ] {
        if descriptor.path != expected_path {
            return Err(ControlError::Integrity(format!(
                "{name} artifact path is not bound to its task directory"
            )));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        configure_no_follow(&mut options);
        let mut file = options
            .open(&descriptor.path)
            .map_err(|source| io_error(&descriptor.path, source))?;
        let metadata = file
            .metadata()
            .map_err(|source| io_error(&descriptor.path, source))?;
        if !metadata.is_file() || metadata.len() != descriptor.bytes {
            return Err(ControlError::Integrity(format!(
                "{name} artifact size does not match its manifest"
            )));
        }
        verify_artifact_permissions(&metadata, name)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|source| io_error(&descriptor.path, source))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if hex_encode(&hasher.finalize()) != descriptor.sha256 {
            return Err(ControlError::Integrity(format!(
                "{name} artifact digest does not match its manifest"
            )));
        }
    }
    Ok(())
}

fn verify_outcome_artifacts(
    outcome: &ExecutionOutcome,
    manifest: &ArtifactManifest,
) -> Result<(), ControlError> {
    if outcome.stdout_path != manifest.stdout.path
        || outcome.stderr_path != manifest.stderr.path
        || outcome.stdout_artifact_bytes != manifest.stdout.bytes
        || outcome.stderr_artifact_bytes != manifest.stderr.bytes
        || outcome.stdout_artifact_sha256 != manifest.stdout.sha256
        || outcome.stderr_artifact_sha256 != manifest.stderr.sha256
        || outcome.stdout_bytes < manifest.stdout.bytes
        || outcome.stderr_bytes < manifest.stderr.bytes
        || (!outcome.output_truncated
            && (outcome.stdout_bytes != manifest.stdout.bytes
                || outcome.stderr_bytes != manifest.stderr.bytes))
        || (outcome.output_truncated
            && outcome.stdout_bytes.saturating_add(outcome.stderr_bytes)
                <= manifest.stdout.bytes.saturating_add(manifest.stderr.bytes))
        || !valid_sha256(&outcome.stdout_sha256)
        || !valid_sha256(&outcome.stderr_sha256)
    {
        return Err(ControlError::Integrity(
            "execution outcome does not match its artifact manifest".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_artifact_permissions(metadata: &fs::Metadata, name: &str) -> Result<(), ControlError> {
    use std::os::unix::fs::PermissionsExt;

    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(ControlError::Integrity(format!(
            "{name} artifact permissions are not mode 0600"
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_artifact_permissions(_metadata: &fs::Metadata, _name: &str) -> Result<(), ControlError> {
    Ok(())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn verify_lease(state: &TaskState, task_id: TaskId, lease_id: &str) -> Result<(), ControlError> {
    if state.status != TaskStatus::Running
        || state
            .lease
            .as_ref()
            .is_none_or(|lease| lease.lease_id != lease_id)
    {
        return Err(ControlError::LeaseMismatch(task_id));
    }
    Ok(())
}

fn note_state(state: &mut TaskState, actor: &str, detail: String) {
    state.revision = state.revision.saturating_add(1);
    state.updated_at = Utc::now();
    state.history.push(crate::StateTransition {
        revision: state.revision,
        at: state.updated_at,
        from: Some(state.status),
        to: state.status,
        actor: actor.into(),
        detail,
        audit_event_id: None,
    });
}

#[cfg(unix)]
fn process_is_alive(pid: u32, expected_identity: Option<&str>) -> bool {
    let native_pid = i32::try_from(pid).unwrap_or(i32::MAX);
    // SAFETY: signal zero checks existence and permission without sending a signal.
    let result = unsafe { libc::kill(native_pid, 0) };
    let alive = if result == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    if !alive {
        return false;
    }
    expected_identity.is_none_or(|expected| process_identity(pid).as_deref() == Some(expected))
}

#[cfg(not(unix))]
const fn process_is_alive(_pid: u32, _expected_identity: Option<&str>) -> bool {
    false
}

#[cfg(unix)]
fn process_group_is_alive(process_group: u32, expected_identity: Option<&str>) -> bool {
    let native_process_group = i32::try_from(process_group).unwrap_or(i32::MAX);
    // SAFETY: signal zero checks the process group's existence without sending a signal.
    let result = unsafe { libc::kill(-native_process_group, 0) };
    let alive = if result == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    if !alive {
        return false;
    }
    expected_identity.is_none_or(|expected| {
        process_identity(process_group).is_none_or(|current| current == expected)
    })
}

#[cfg(not(unix))]
const fn process_group_is_alive(_process_group: u32, _expected_identity: Option<&str>) -> bool {
    // Fail closed: the portable standard library cannot establish that the
    // recorded worker and its descendants have stopped.
    true
}

#[cfg(target_os = "linux")]
fn process_identity(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let command_end = stat.rfind(')')?;
    let start_time = stat.get(command_end + 2..)?.split_whitespace().nth(19)?;
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!("linux:{}:{start_time}", boot_id.trim()))
}

#[cfg(not(target_os = "linux"))]
const fn process_identity(_pid: u32) -> Option<String> {
    None
}

#[derive(Debug)]
pub struct TaskLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: File,
}

impl TaskLock {
    fn shared(path: &Path) -> Result<Self, ControlError> {
        Self::open(path, false)
    }

    fn exclusive(path: &Path) -> Result<Self, ControlError> {
        Self::open(path, true)
    }

    fn open(path: &Path, exclusive: bool) -> Result<Self, ControlError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        configure_no_follow(&mut options);
        let file = options
            .open(path)
            .map_err(|source| io_error(path, source))?;
        lock_file(&file, path, exclusive)?;
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for TaskLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // SAFETY: the descriptor is live until this Drop implementation returns.
        let _ignored = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
fn lock_file(file: &File, path: &Path, exclusive: bool) -> Result<(), ControlError> {
    use std::os::fd::AsRawFd;

    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: the descriptor remains live in TaskLock while the lock is held.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock_file(_file: &File, _path: &Path, _exclusive: bool) -> Result<(), ControlError> {
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, ControlError> {
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_json_new(path: &Path, value: &impl Serialize) -> Result<(), ControlError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    configure_secure_open(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")
        .map_err(|source| io_error(path, source))?;
    file.sync_all().map_err(|source| io_error(path, source))?;
    secure_file(&file, path)
}

fn atomic_write_json(path: &Path, value: &impl Serialize) -> Result<(), ControlError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write(path, &bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ControlError> {
    let parent = path
        .parent()
        .ok_or_else(|| ControlError::Integrity(format!("path {} has no parent", path.display())))?;
    let temporary = parent.join(format!(
        ".{}-{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        Uuid::new_v4()
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        configure_secure_open(&mut options);
        let mut file = options
            .open(&temporary)
            .map_err(|source| io_error(&temporary, source))?;
        file.write_all(bytes)
            .map_err(|source| io_error(&temporary, source))?;
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            file.write_all(b"\n")
                .map_err(|source| io_error(&temporary, source))?;
        }
        file.sync_all()
            .map_err(|source| io_error(&temporary, source))?;
        secure_file(&file, &temporary)?;
        fs::rename(&temporary, path).map_err(|source| io_error(path, source))?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ignored = fs::remove_file(&temporary);
    }
    result
}

fn create_lock_file(path: &Path) -> Result<(), ControlError> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    configure_secure_open(&mut options);
    let file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    file.sync_all().map_err(|source| io_error(path, source))?;
    secure_file(&file, path)
}

#[cfg(unix)]
fn configure_secure_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_secure_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn configure_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn secure_file(file: &File, path: &Path) -> Result<(), ControlError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the descriptor is live and mode contains only permission bits.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_file(_file: &File, _path: &Path) -> Result<(), ControlError> {
    Ok(())
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> Result<(), ControlError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|source| io_error(path, source))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_directory(_path: &Path) -> Result<(), ControlError> {
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), ControlError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io_error(path, source))
}

fn io_error(path: &Path, source: std::io::Error) -> ControlError {
    ControlError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use aghv_core::{TaskSpec, TerminationReason};
    use aghv_executor::ExecutionRequirements;
    use aghv_policy::{Policy, Rule, RuleAction};

    use super::*;

    fn temporary_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-control-{}-{name}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    fn prepared(workspace: &Path, action: RuleAction) -> PreparedAdmission {
        prepared_with_requirements(workspace, action, ExecutionRequirements::unsafe_local())
    }

    fn prepared_with_audit(
        workspace: &Path,
        action: RuleAction,
        audit_path: &Path,
    ) -> PreparedAdmission {
        prepared_with_requirements(
            workspace,
            action,
            ExecutionRequirements::unsafe_local().with_evidence_paths(audit_path, None),
        )
    }

    fn prepared_with_requirements(
        workspace: &Path,
        action: RuleAction,
        requirements: ExecutionRequirements,
    ) -> PreparedAdmission {
        let capability = "fs.read:/workspace/**".parse().unwrap();
        let policy = Policy::deny_by_default("test").with_rule(Rule::new(
            "workspace-read",
            capability,
            action,
        ));
        let task = TaskSpec::new("test", vec!["true".into()]).with_capabilities(
            ["fs.read:/workspace/file".parse().unwrap()]
                .into_iter()
                .collect(),
        );
        PreparedAdmission::prepare_with_requirements(task, policy, workspace, requirements).unwrap()
    }

    fn selection() -> BackendSelectionAudit {
        BackendSelectionAudit {
            backend: "unsafe-local-process".into(),
            plan_digest: "plan".into(),
            security_level: "unsafe".into(),
        }
    }

    fn completed_transactional_task(
        store: &ControlStore,
        workspace: &Path,
        audit: &Path,
    ) -> TaskId {
        let task = TaskSpec::new("transaction test", vec!["true".into()]);
        let task_id = task.id;
        let binding = store.prepare_transaction(task_id, workspace).unwrap();
        let requirements = ExecutionRequirements::unsafe_local()
            .with_evidence_paths(audit, Some(store.root().to_path_buf()))
            .with_transactional_workspace(binding.clone());
        let prepared = PreparedAdmission::prepare_with_requirements(
            task,
            Policy::deny_by_default("transaction-test"),
            workspace,
            requirements,
        )
        .unwrap();
        store.submit(&prepared).unwrap();
        store
            .resolve_approval(
                task_id,
                ApprovalDecision::Approved,
                "operator",
                "transaction reviewed",
                TimeDelta::minutes(5),
            )
            .unwrap();
        let lease = store.acquire_execution(task_id, &selection()).unwrap();
        store
            .snapshot_store()
            .materialize(&binding.base_snapshot, &binding.work_directory)
            .unwrap();
        fs::write(binding.work_directory.join("result.txt"), b"staged").unwrap();
        let result = store
            .snapshot_store()
            .capture_with_id(
                binding.result_snapshot_id,
                task_id,
                "workspace result",
                &binding.work_directory,
            )
            .unwrap();
        let result = SnapshotRef::from(&result);
        store
            .record_workspace_snapshot(task_id, &lease.lease_id, &result)
            .unwrap();
        let artifacts = store
            .persist_artifacts(task_id, &lease.lease_id, b"", b"")
            .unwrap();
        store
            .finish_execution(
                task_id,
                &lease.lease_id,
                ExecutionOutcome {
                    backend: "unsafe-local-process".into(),
                    termination: TerminationReason::Exit(0),
                    exit_code: Some(0),
                    stdout_bytes: 0,
                    stderr_bytes: 0,
                    stdout_sha256:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    stderr_sha256:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    output_truncated: false,
                    stdout_path: artifacts.stdout.path.clone(),
                    stderr_path: artifacts.stderr.path.clone(),
                    stdout_artifact_bytes: artifacts.stdout.bytes,
                    stderr_artifact_bytes: artifacts.stderr.bytes,
                    stdout_artifact_sha256: artifacts.stdout.sha256.clone(),
                    stderr_artifact_sha256: artifacts.stderr.sha256.clone(),
                    started_at: Utc::now(),
                    finished_at: Utc::now(),
                },
            )
            .unwrap();
        store.reconcile_audit(task_id).unwrap();
        task_id
    }

    #[test]
    fn task_survives_reopen_and_exact_approval_is_required() {
        let root = temporary_root("approval");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let submitted = store
            .submit(&prepared(&workspace, RuleAction::RequireApproval))
            .unwrap();
        let id = submitted.request.task.id;
        assert_eq!(submitted.state.status, TaskStatus::AwaitingApproval);
        drop(store);

        let store = ControlStore::open(root.join("state")).unwrap();
        let approved = store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "reviewed request",
                TimeDelta::minutes(5),
            )
            .unwrap();
        assert_eq!(approved.state.status, TaskStatus::Ready);
        let lease = store.acquire_execution(id, &selection()).unwrap();
        assert!(store
            .acquire_execution(id, &selection())
            .is_err_and(|error| matches!(error, ControlError::LeaseConflict(_))));
        #[cfg(unix)]
        assert!(matches!(
            store.recover_execution(id, "operator", "not actually abandoned"),
            Err(ControlError::LeaseStillActive { .. })
        ));
        let artifacts = store
            .persist_artifacts(id, &lease.lease_id, b"ok\n", b"")
            .unwrap();
        let finished = store
            .finish_execution(
                id,
                &lease.lease_id,
                ExecutionOutcome {
                    backend: "unsafe-local-process".into(),
                    termination: TerminationReason::Exit(0),
                    exit_code: Some(0),
                    stdout_bytes: 3,
                    stderr_bytes: 0,
                    stdout_sha256: "0".repeat(64),
                    stderr_sha256: "1".repeat(64),
                    output_truncated: false,
                    stdout_path: artifacts.stdout.path.clone(),
                    stderr_path: artifacts.stderr.path.clone(),
                    stdout_artifact_bytes: artifacts.stdout.bytes,
                    stderr_artifact_bytes: artifacts.stderr.bytes,
                    stdout_artifact_sha256: artifacts.stdout.sha256.clone(),
                    stderr_artifact_sha256: artifacts.stderr.sha256.clone(),
                    started_at: Utc::now(),
                    finished_at: Utc::now(),
                },
            )
            .unwrap();
        assert_eq!(finished.state.status, TaskStatus::Completed);
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn cancellation_is_observable_by_the_lease_holder() {
        let root = temporary_root("cancel");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task = store
            .submit(&prepared(&workspace, RuleAction::Allow))
            .unwrap();
        let id = task.request.task.id;
        store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "unsafe execution reviewed",
                TimeDelta::minutes(5),
            )
            .unwrap();
        let lease = store.acquire_execution(id, &selection()).unwrap();
        store
            .request_cancellation(id, "operator", "stop now")
            .unwrap();
        assert!(store.cancellation_requested(id, &lease.lease_id).unwrap());
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn expired_approval_is_durably_returned_to_waiting() {
        let root = temporary_root("expired");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task = store
            .submit(&prepared(&workspace, RuleAction::RequireApproval))
            .unwrap();
        let id = task.request.task.id;
        store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "short approval",
                TimeDelta::milliseconds(1),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(matches!(
            store.ensure_ready(id),
            Err(ControlError::ApprovalExpired { .. })
        ));
        assert_eq!(
            store.load(id).unwrap().state.status,
            TaskStatus::AwaitingApproval
        );
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn audit_delivery_resumes_idempotently_after_a_crash_window() {
        let root = temporary_root("audit-reconcile");
        let workspace = root.join("workspace");
        let audit = root.join("audit.jsonl");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let submitted = store
            .submit(&prepared_with_audit(
                &workspace,
                RuleAction::RequireApproval,
                &audit,
            ))
            .unwrap();
        let id = submitted.request.task.id;
        assert_eq!(submitted.state.audit_events.len(), 3);
        assert!(submitted
            .state
            .audit_events
            .iter()
            .all(|entry| entry.delivered_at.is_none()));

        let first = submitted.state.audit_events.first().unwrap();
        let append =
            aghv_audit::append_file_idempotent(&audit, &first.event_id, first.event.clone())
                .unwrap();
        assert!(append.appended);

        // This models a crash after the audit append but before task state was
        // updated to acknowledge delivery.
        let reconciliation = store.reconcile_audit(id).unwrap();
        assert_eq!(reconciliation.pending_before, 3);
        assert_eq!(reconciliation.appended, 2);
        assert_eq!(reconciliation.already_present, 1);
        assert_eq!(aghv_audit::verify_file(&audit).unwrap().len(), 3);
        assert!(store
            .load(id)
            .unwrap()
            .state
            .audit_events
            .iter()
            .all(|entry| entry.delivered_at.is_some()));
        assert_eq!(store.reconcile_audit(id).unwrap().pending_before, 0);
        store.verify_task(id).unwrap();
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn unavailable_audit_log_leaves_recoverable_intent() {
        let root = temporary_root("audit-unavailable");
        let workspace = root.join("workspace");
        let blocked_parent = root.join("blocked");
        let audit = blocked_parent.join("audit.jsonl");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(&blocked_parent, b"not a directory").unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let submitted = store
            .submit(&prepared_with_audit(
                &workspace,
                RuleAction::RequireApproval,
                &audit,
            ))
            .unwrap();
        let id = submitted.request.task.id;
        assert!(store.reconcile_audit(id).is_err());
        assert!(store
            .load(id)
            .unwrap()
            .state
            .audit_events
            .iter()
            .all(|entry| entry.delivered_at.is_none()));

        fs::remove_file(&blocked_parent).unwrap();
        fs::create_dir(&blocked_parent).unwrap();
        assert_eq!(store.reconcile_audit(id).unwrap().appended, 3);
        store.verify_task(id).unwrap();
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn artifact_manifest_detects_same_size_tampering() {
        let root = temporary_root("artifact-tamper");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task = store
            .submit(&prepared(&workspace, RuleAction::RequireApproval))
            .unwrap();
        let id = task.request.task.id;
        store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "reviewed request",
                TimeDelta::minutes(5),
            )
            .unwrap();
        let lease = store.acquire_execution(id, &selection()).unwrap();
        let artifacts = store
            .persist_artifacts(id, &lease.lease_id, b"ok\n", b"")
            .unwrap();
        store
            .finish_execution(
                id,
                &lease.lease_id,
                ExecutionOutcome {
                    backend: "unsafe-local-process".into(),
                    termination: TerminationReason::Exit(0),
                    exit_code: Some(0),
                    stdout_bytes: 3,
                    stderr_bytes: 0,
                    stdout_sha256: "0".repeat(64),
                    stderr_sha256: "1".repeat(64),
                    output_truncated: false,
                    stdout_path: artifacts.stdout.path.clone(),
                    stderr_path: artifacts.stderr.path.clone(),
                    stdout_artifact_bytes: artifacts.stdout.bytes,
                    stderr_artifact_bytes: artifacts.stderr.bytes,
                    stdout_artifact_sha256: artifacts.stdout.sha256.clone(),
                    stderr_artifact_sha256: artifacts.stderr.sha256.clone(),
                    started_at: Utc::now(),
                    finished_at: Utc::now(),
                },
            )
            .unwrap();
        fs::write(&artifacts.stdout.path, b"no\n").unwrap();
        assert!(matches!(store.load(id), Err(ControlError::Integrity(_))));
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn workspace_apply_and_rollback_require_audited_intent_and_explicit_recovery() {
        let root = temporary_root("transaction-recovery");
        let workspace = root.join("workspace");
        let audit = root.join("audit.jsonl");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("base.txt"), b"base").unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task_id = completed_transactional_task(&store, &workspace, &audit);

        let applying = store.begin_workspace_apply(task_id, false).unwrap();
        assert_eq!(
            applying
                .state
                .workspace_transaction
                .as_ref()
                .unwrap()
                .status,
            WorkspaceTransactionStatus::Applying
        );
        assert!(matches!(
            store.complete_workspace_apply(task_id, false),
            Err(ControlError::Integrity(message))
                if message.contains("intent has not reached")
        ));
        assert_eq!(fs::read(workspace.join("base.txt")).unwrap(), b"base");

        store.reconcile_audit(task_id).unwrap();
        fs::write(workspace.join("partial.txt"), b"interrupted apply").unwrap();
        assert!(matches!(
            store.complete_workspace_apply(task_id, false),
            Err(ControlError::WorkspaceRecoveryRequired(id)) if id == task_id
        ));
        let applied = store.complete_workspace_apply(task_id, true).unwrap();
        assert_eq!(
            applied.state.workspace_transaction.as_ref().unwrap().status,
            WorkspaceTransactionStatus::Applied
        );
        assert!(workspace.join("result.txt").is_file());
        assert!(!workspace.join("partial.txt").exists());

        store.reconcile_audit(task_id).unwrap();
        store.begin_workspace_rollback(task_id, false).unwrap();
        assert!(matches!(
            store.complete_workspace_rollback(task_id),
            Err(ControlError::Integrity(message))
                if message.contains("intent has not reached")
        ));
        store.reconcile_audit(task_id).unwrap();
        fs::write(workspace.join("partial.txt"), b"interrupted rollback").unwrap();
        assert!(matches!(
            store.complete_workspace_rollback(task_id),
            Err(ControlError::Snapshot(
                SnapshotError::WorkspaceConflict { .. }
            ))
        ));
        store.begin_workspace_rollback(task_id, true).unwrap();
        let rolled_back = store.complete_workspace_rollback(task_id).unwrap();
        assert_eq!(
            rolled_back
                .state
                .workspace_transaction
                .as_ref()
                .unwrap()
                .status,
            WorkspaceTransactionStatus::RolledBack
        );
        assert_eq!(fs::read(workspace.join("base.txt")).unwrap(), b"base");
        assert!(!workspace.join("result.txt").exists());
        assert!(!workspace.join("partial.txt").exists());
        store.reconcile_audit(task_id).unwrap();
        store.verify_task(task_id).unwrap();
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_process_identity_is_stable_for_the_current_process() {
        let first = process_identity(std::process::id()).unwrap();
        let second = process_identity(std::process::id()).unwrap();
        assert_eq!(first, second);
        assert!(first.starts_with("linux:"));
        assert!(process_identity(u32::MAX).is_none());
    }

    #[test]
    fn legacy_control_state_without_an_outbox_remains_readable() {
        let root = temporary_root("legacy-state");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let prepared = prepared(&workspace, RuleAction::RequireApproval);
        let mut request = StoredRequest::from_prepared(&prepared);
        request.schema_version = 1;
        let mut state = TaskState::new(&request);
        state.schema_version = 1;
        state.audit_events.clear();
        for transition in &mut state.history {
            transition.audit_event_id = None;
        }
        PersistedTask { request, state }.verify().unwrap();
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn version_two_control_state_remains_readable() {
        let root = temporary_root("version-two-state");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let prepared = prepared(&workspace, RuleAction::RequireApproval);
        let mut request = StoredRequest::from_prepared(&prepared);
        request.schema_version = OUTBOX_CONTROL_SCHEMA_VERSION;
        let mut state = TaskState::new(&request);
        state.schema_version = OUTBOX_CONTROL_SCHEMA_VERSION;
        PersistedTask { request, state }.verify().unwrap();
        let _ignored = fs::remove_dir_all(root);
    }
}
