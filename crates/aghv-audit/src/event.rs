//! Security-relevant events recorded in the audit log.

use aghv_core::{Capability, TaskId};
use serde::{Deserialize, Serialize};

/// A single auditable occurrence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    /// A task was submitted for admission.
    TaskSubmitted {
        task_id: TaskId,
        description: String,
    },
    /// The policy engine reached a verdict.
    PolicyDecision { task_id: TaskId, verdict: String },
    /// An approval gate resolved an escalated task.
    ApprovalResolved {
        task_id: TaskId,
        approved: bool,
        approver: String,
    },
    /// A capability was exercised during execution.
    CapabilityUsed {
        task_id: TaskId,
        capability: Capability,
    },
    /// A task finished executing.
    TaskFinished {
        task_id: TaskId,
        exit_code: Option<i32>,
        limit_exceeded: bool,
    },
    /// A snapshot was taken or restored.
    Snapshot {
        task_id: TaskId,
        snapshot_id: String,
        restored: bool,
    },
}
