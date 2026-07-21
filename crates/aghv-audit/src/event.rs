//! Typed security-relevant events recorded in the durable audit log.

use aghv_core::{Capability, ResourceLimits, TaskId, TaskStatus, TerminationReason};
use aghv_executor::ExecutionRequirements;
use aghv_policy::PolicyEvaluation;
use aghv_snapshot::{ChangeSummary, SnapshotId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    TaskSubmitted {
        task_id: TaskId,
        description: String,
        task_digest: String,
        request_digest: String,
        command: Vec<String>,
        workspace: String,
        capabilities: Vec<Capability>,
        limits: ResourceLimits,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution_requirements: Option<ExecutionRequirements>,
    },
    PolicyDecision {
        task_id: TaskId,
        policy: String,
        policy_digest: String,
        evaluation: PolicyEvaluation,
    },
    TaskStatusChanged {
        task_id: TaskId,
        from: TaskStatus,
        to: TaskStatus,
        detail: String,
    },
    ApprovalResolved {
        task_id: TaskId,
        approved: bool,
        approver: String,
        request_digest: String,
        expires_at: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    BackendSelected {
        task_id: TaskId,
        backend: String,
        plan_digest: String,
        security_level: String,
    },
    BackendRejected {
        task_id: TaskId,
        backend: String,
        reasons: Vec<String>,
    },
    ExecutionLeaseAcquired {
        task_id: TaskId,
        lease_id: String,
        holder_pid: u32,
    },
    CancellationRequested {
        task_id: TaskId,
        requested_by: String,
        reason: String,
    },
    ExecutionRecovered {
        task_id: TaskId,
        previous_lease_id: String,
        recovered_by: String,
        reason: String,
    },
    TaskFinished {
        task_id: TaskId,
        exit_code: Option<i32>,
        termination: TerminationReason,
        stdout_bytes: u64,
        stderr_bytes: u64,
        stdout_sha256: String,
        stderr_sha256: String,
        output_truncated: bool,
    },
    TaskFailed {
        task_id: TaskId,
        stage: String,
        error: String,
    },
    WorkspacePrepared {
        task_id: TaskId,
        base_snapshot_id: SnapshotId,
        base_root_digest: String,
        result_snapshot_id: SnapshotId,
        workspace_quota_bytes: Option<u64>,
    },
    WorkspaceChangesCaptured {
        task_id: TaskId,
        base_snapshot_id: SnapshotId,
        result_snapshot_id: SnapshotId,
        result_root_digest: String,
        changeset_digest: String,
        summary: ChangeSummary,
    },
    WorkspaceApplyStarted {
        task_id: TaskId,
        changeset_digest: String,
        expected_root_digest: String,
    },
    WorkspaceApplied {
        task_id: TaskId,
        snapshot_id: SnapshotId,
        root_digest: String,
    },
    WorkspaceRollbackStarted {
        task_id: TaskId,
        base_snapshot_id: SnapshotId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_root_digest: Option<String>,
    },
    WorkspaceRolledBack {
        task_id: TaskId,
        snapshot_id: SnapshotId,
        root_digest: String,
        restored_source: bool,
    },
    WorkspaceTransactionAborted {
        task_id: TaskId,
        reason: String,
    },
    TaskReplayed {
        task_id: TaskId,
        source_task_id: TaskId,
        base_snapshot_id: SnapshotId,
    },
    /// Legacy version-1 snapshot event retained for log compatibility.
    Snapshot {
        task_id: TaskId,
        snapshot_id: String,
        restored: bool,
    },
}

impl AuditEvent {
    pub const fn task_id(&self) -> TaskId {
        match self {
            Self::TaskSubmitted { task_id, .. }
            | Self::PolicyDecision { task_id, .. }
            | Self::TaskStatusChanged { task_id, .. }
            | Self::ApprovalResolved { task_id, .. }
            | Self::BackendSelected { task_id, .. }
            | Self::BackendRejected { task_id, .. }
            | Self::ExecutionLeaseAcquired { task_id, .. }
            | Self::CancellationRequested { task_id, .. }
            | Self::ExecutionRecovered { task_id, .. }
            | Self::TaskFinished { task_id, .. }
            | Self::TaskFailed { task_id, .. }
            | Self::WorkspacePrepared { task_id, .. }
            | Self::WorkspaceChangesCaptured { task_id, .. }
            | Self::WorkspaceApplyStarted { task_id, .. }
            | Self::WorkspaceApplied { task_id, .. }
            | Self::WorkspaceRollbackStarted { task_id, .. }
            | Self::WorkspaceRolledBack { task_id, .. }
            | Self::WorkspaceTransactionAborted { task_id, .. }
            | Self::TaskReplayed { task_id, .. }
            | Self::Snapshot { task_id, .. } => *task_id,
        }
    }
}
