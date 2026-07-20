//! Typed security-relevant events recorded in the durable audit log.

use aghv_core::{Capability, ResourceLimits, TaskId, TaskStatus, TerminationReason};
use aghv_policy::PolicyEvaluation;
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
    Snapshot {
        task_id: TaskId,
        snapshot_id: String,
        restored: bool,
    },
}
