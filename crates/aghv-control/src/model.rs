use std::path::{Path, PathBuf};

use aghv_core::{TaskId, TaskSpec, TaskStatus, TerminationReason};
use aghv_executor::{AdmissionError, ApprovalRecord, ExecutionRequirements, PreparedAdmission};
use aghv_policy::{Decision, Policy, PolicyEvaluation};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ControlError;

pub const CONTROL_SCHEMA_VERSION: u32 = 1;

/// Immutable, re-playable input to admission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRequest {
    pub schema_version: u32,
    pub task: TaskSpec,
    pub policy: Policy,
    pub workspace: PathBuf,
    pub requirements: ExecutionRequirements,
    pub task_digest: String,
    pub policy_digest: String,
    pub request_digest: String,
    pub evaluation: PolicyEvaluation,
    /// Unsafe backends require an operator approval even if policy allows all
    /// requested capabilities.
    pub operator_approval_required: bool,
}

impl StoredRequest {
    pub fn from_prepared(prepared: &PreparedAdmission) -> Self {
        Self {
            schema_version: CONTROL_SCHEMA_VERSION,
            task: prepared.task().clone(),
            policy: prepared.policy().clone(),
            workspace: prepared.workspace().to_path_buf(),
            requirements: prepared.requirements().clone(),
            task_digest: prepared.task_digest().to_owned(),
            policy_digest: prepared.policy_digest().to_owned(),
            request_digest: prepared.request_digest().to_owned(),
            evaluation: prepared.evaluation().clone(),
            operator_approval_required: matches!(
                prepared.requirements().backend,
                aghv_executor::BackendClass::UnsafeLocal
            ),
        }
    }

    /// Rebuild admission and reject any mutation of persisted bound inputs.
    pub fn prepare(&self) -> Result<PreparedAdmission, ControlError> {
        if self.schema_version != CONTROL_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedSchema(self.schema_version));
        }
        let prepared = PreparedAdmission::prepare_with_requirements(
            self.task.clone(),
            self.policy.clone(),
            &self.workspace,
            self.requirements.clone(),
        )?;
        if prepared.task_digest() != self.task_digest
            || prepared.policy_digest() != self.policy_digest
            || prepared.request_digest() != self.request_digest
            || prepared.evaluation() != &self.evaluation
        {
            return Err(ControlError::Integrity(
                "persisted request does not match its bound digests".into(),
            ));
        }
        Ok(prepared)
    }

    pub fn policy_requires_approval(&self) -> bool {
        matches!(self.evaluation.decision, Decision::RequireApproval { .. })
    }

    pub fn requires_approval(&self) -> bool {
        self.operator_approval_required || self.policy_requires_approval()
    }

    pub fn initial_status(&self) -> TaskStatus {
        match self.evaluation.decision {
            Decision::Deny { .. } => TaskStatus::Cancelled,
            Decision::RequireApproval { .. } => TaskStatus::AwaitingApproval,
            Decision::Allow { .. } if self.operator_approval_required => {
                TaskStatus::AwaitingApproval
            }
            Decision::Allow { .. } => TaskStatus::Ready,
        }
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn approval_for_admission(
        &self,
        envelope: Option<&ApprovalEnvelope>,
    ) -> Result<Option<ApprovalRecord>, ControlError> {
        if !self.requires_approval() {
            return Ok(None);
        }
        let envelope = envelope.ok_or(ControlError::ApprovalRequired(self.task.id))?;
        if envelope.decision != ApprovalDecision::Approved {
            return Err(ControlError::ApprovalRequired(self.task.id));
        }
        Ok(Some(ApprovalRecord {
            request_digest: envelope.request_digest.clone(),
            approver: envelope.approver.clone(),
            approved_at: envelope.resolved_at,
            expires_at: envelope.expires_at,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Rejected,
}

/// Store-authenticated resolution of an approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEnvelope {
    pub schema_version: u32,
    pub approval_id: String,
    pub task_id: TaskId,
    pub request_digest: String,
    pub decision: ApprovalDecision,
    pub approver: String,
    pub reason: String,
    pub resolved_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub authority: String,
    pub nonce: String,
    pub signature: String,
}

impl ApprovalEnvelope {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLease {
    pub lease_id: String,
    pub holder_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_process_group: Option<u32>,
    pub acquired_at: DateTime<Utc>,
    pub heartbeat_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancellationRequest {
    pub requested_at: DateTime<Utc>,
    pub requested_by: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub backend: String,
    pub termination: TerminationReason,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub output_truncated: bool,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransition {
    pub revision: u64,
    pub at: DateTime<Utc>,
    pub from: Option<TaskStatus>,
    pub to: TaskStatus,
    pub actor: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskState {
    pub schema_version: u32,
    pub task_id: TaskId,
    pub request_digest: String,
    pub status: TaskStatus,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub approval: Option<ApprovalEnvelope>,
    pub lease: Option<ExecutionLease>,
    pub cancellation: Option<CancellationRequest>,
    pub outcome: Option<ExecutionOutcome>,
    pub last_error: Option<String>,
    pub history: Vec<StateTransition>,
}

impl TaskState {
    pub fn new(request: &StoredRequest) -> Self {
        let status = request.initial_status();
        let now = Utc::now();
        let detail = match &request.evaluation.decision {
            Decision::Deny { reason } => format!("policy denied task: {reason:?}"),
            Decision::RequireApproval { .. } => "policy requires approval".into(),
            Decision::Allow { .. } if request.operator_approval_required => {
                "unsafe backend requires explicit operator approval".into()
            }
            Decision::Allow { .. } => "task admitted and ready".into(),
        };
        Self {
            schema_version: CONTROL_SCHEMA_VERSION,
            task_id: request.task.id,
            request_digest: request.request_digest.clone(),
            status,
            revision: 0,
            updated_at: now,
            approval: None,
            lease: None,
            cancellation: None,
            outcome: None,
            last_error: None,
            history: vec![StateTransition {
                revision: 0,
                at: now,
                from: Some(TaskStatus::Pending),
                to: status,
                actor: "control-plane".into(),
                detail,
            }],
        }
    }

    pub fn transition(
        &mut self,
        next: TaskStatus,
        actor: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<(), ControlError> {
        if !self.status.can_transition_to(next) {
            return Err(ControlError::InvalidTransition {
                task_id: self.task_id,
                from: self.status,
                to: next,
            });
        }
        let from = self.status;
        self.revision = self.revision.saturating_add(1);
        self.updated_at = Utc::now();
        self.status = next;
        self.history.push(StateTransition {
            revision: self.revision,
            at: self.updated_at,
            from: Some(from),
            to: next,
            actor: actor.into(),
            detail: detail.into(),
        });
        Ok(())
    }

    pub fn verify_for(&self, request: &StoredRequest) -> Result<(), ControlError> {
        if self.schema_version != CONTROL_SCHEMA_VERSION {
            return Err(ControlError::UnsupportedSchema(self.schema_version));
        }
        if self.task_id != request.task.id || self.request_digest != request.request_digest {
            return Err(ControlError::Integrity(
                "mutable task state is not bound to the stored request".into(),
            ));
        }
        for (index, transition) in self.history.iter().enumerate() {
            if transition.revision != index as u64 {
                return Err(ControlError::Integrity(format!(
                    "task history revision {} is out of sequence",
                    transition.revision
                )));
            }
            let expected_from = if index == 0 {
                TaskStatus::Pending
            } else {
                self.history[index - 1].to
            };
            if transition.from != Some(expected_from)
                || (transition.to != expected_from
                    && !expected_from.can_transition_to(transition.to))
            {
                return Err(ControlError::Integrity(format!(
                    "task history contains an invalid transition at revision {}",
                    transition.revision
                )));
            }
        }
        if self
            .history
            .last()
            .is_none_or(|last| last.revision != self.revision || last.to != self.status)
        {
            return Err(ControlError::Integrity(
                "task history head does not match mutable state".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedTask {
    pub request: StoredRequest,
    pub state: TaskState,
}

impl PersistedTask {
    pub fn verify(&self) -> Result<(), ControlError> {
        self.request.prepare()?;
        self.state.verify_for(&self.request)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSummary {
    pub task_id: TaskId,
    pub description: String,
    pub status: TaskStatus,
    pub request_digest: String,
    pub backend: aghv_executor::BackendClass,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&PersistedTask> for TaskSummary {
    fn from(task: &PersistedTask) -> Self {
        Self {
            task_id: task.request.task.id,
            description: task.request.task.description.clone(),
            status: task.state.status,
            request_digest: task.request.request_digest.clone(),
            backend: task.request.requirements.backend,
            created_at: task.request.task.created_at,
            updated_at: task.state.updated_at,
        }
    }
}

impl From<AdmissionError> for ControlError {
    fn from(error: AdmissionError) -> Self {
        Self::Admission(error.to_string())
    }
}
