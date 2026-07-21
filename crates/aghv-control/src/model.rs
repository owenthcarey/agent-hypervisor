use std::path::{Path, PathBuf};

use aghv_audit::AuditEvent;
use aghv_core::{TaskId, TaskSpec, TaskStatus, TerminationReason};
use aghv_executor::{
    AdmissionError, ApprovalRecord, ExecutionRequirements, PreparedAdmission, WorkspaceMode,
};
use aghv_policy::{Decision, Policy, PolicyEvaluation};
use aghv_snapshot::{Changeset, SnapshotId, SnapshotRef};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ControlError;

pub const CONTROL_SCHEMA_VERSION: u32 = 3;
const LEGACY_CONTROL_SCHEMA_VERSION: u32 = 1;
pub(crate) const OUTBOX_CONTROL_SCHEMA_VERSION: u32 = 2;

const fn supported_schema(version: u32) -> bool {
    matches!(
        version,
        LEGACY_CONTROL_SCHEMA_VERSION | OUTBOX_CONTROL_SCHEMA_VERSION | CONTROL_SCHEMA_VERSION
    )
}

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
        if !supported_schema(self.schema_version) {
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
    pub holder_process_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_process_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_process_identity: Option<String>,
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
    #[serde(default)]
    pub stdout_artifact_bytes: u64,
    #[serde(default)]
    pub stderr_artifact_bytes: u64,
    #[serde(default)]
    pub stdout_artifact_sha256: String,
    #[serde(default)]
    pub stderr_artifact_sha256: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDescriptor {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub recorded_at: DateTime<Utc>,
    pub stdout: ArtifactDescriptor,
    pub stderr: ArtifactDescriptor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceTransactionStatus {
    Prepared,
    ChangesCaptured,
    Applying,
    Applied,
    RollingBack,
    RolledBack,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTransactionState {
    pub status: WorkspaceTransactionStatus,
    pub base_snapshot: SnapshotRef,
    pub result_snapshot_id: SnapshotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_snapshot: Option<SnapshotRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changeset: Option<Changeset>,
    pub workspace_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub rollback_restores_source: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_expected_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableAuditEntry {
    pub sequence: u64,
    pub event_id: String,
    pub event: AuditEvent,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransition {
    pub revision: u64,
    pub at: DateTime<Utc>,
    pub from: Option<TaskStatus>,
    pub to: TaskStatus,
    pub actor: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_transaction: Option<WorkspaceTransactionState>,
    pub last_error: Option<String>,
    pub history: Vec<StateTransition>,
    #[serde(default)]
    pub audit_events: Vec<DurableAuditEntry>,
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
        let workspace_transaction = request
            .requirements
            .transaction
            .as_ref()
            .map(|transaction| WorkspaceTransactionState {
                status: WorkspaceTransactionStatus::Prepared,
                base_snapshot: transaction.base_snapshot.clone(),
                result_snapshot_id: transaction.result_snapshot_id,
                result_snapshot: None,
                changeset: None,
                workspace_quota_bytes: request.task.limits.disk_write_bytes,
                apply_started_at: None,
                rollback_restores_source: false,
                rollback_expected_digest: None,
                resolved_at: None,
            });
        let mut state = Self {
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
            artifacts: None,
            workspace_transaction,
            last_error: None,
            history: Vec::new(),
            audit_events: Vec::new(),
        };
        state.queue_audit(AuditEvent::TaskSubmitted {
            task_id: request.task.id,
            description: request.task.description.clone(),
            task_digest: request.task_digest.clone(),
            request_digest: request.request_digest.clone(),
            command: request.task.command.clone(),
            workspace: request.workspace.display().to_string(),
            capabilities: request.task.capabilities.iter().cloned().collect(),
            limits: request.task.limits.clone(),
            execution_requirements: Some(request.requirements.clone()),
        });
        state.queue_audit(AuditEvent::PolicyDecision {
            task_id: request.task.id,
            policy: request.policy.name.clone(),
            policy_digest: request.policy_digest.clone(),
            evaluation: request.evaluation.clone(),
        });
        if let Some(transaction) = &request.requirements.transaction {
            state.queue_audit(AuditEvent::WorkspacePrepared {
                task_id: request.task.id,
                base_snapshot_id: transaction.base_snapshot.id,
                base_root_digest: transaction.base_snapshot.root_digest.clone(),
                result_snapshot_id: transaction.result_snapshot_id,
                workspace_quota_bytes: request.task.limits.disk_write_bytes,
            });
            if let Some(source) = request.task.metadata.get("aghv.replay.source_task") {
                if let Ok(source_task_id) = source.parse() {
                    state.queue_audit(AuditEvent::TaskReplayed {
                        task_id: request.task.id,
                        source_task_id,
                        base_snapshot_id: transaction.base_snapshot.id,
                    });
                }
            }
        }
        let audit_event_id = state.queue_audit(AuditEvent::TaskStatusChanged {
            task_id: request.task.id,
            from: TaskStatus::Pending,
            to: status,
            detail: detail.clone(),
        });
        state.history.push(StateTransition {
            revision: 0,
            at: now,
            from: Some(TaskStatus::Pending),
            to: status,
            actor: "control-plane".into(),
            detail,
            audit_event_id: Some(audit_event_id),
        });
        state
    }

    pub fn queue_audit(&mut self, event: AuditEvent) -> String {
        let event_id = uuid::Uuid::new_v4().to_string();
        self.audit_events.push(DurableAuditEntry {
            sequence: self.audit_events.len() as u64,
            event_id: event_id.clone(),
            event,
            created_at: Utc::now(),
            delivered_at: None,
            record_sequence: None,
            record_hash: None,
        });
        event_id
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
        let detail = detail.into();
        let audit_event_id = self.queue_audit(AuditEvent::TaskStatusChanged {
            task_id: self.task_id,
            from,
            to: next,
            detail: detail.clone(),
        });
        self.history.push(StateTransition {
            revision: self.revision,
            at: self.updated_at,
            from: Some(from),
            to: next,
            actor: actor.into(),
            detail,
            audit_event_id: Some(audit_event_id),
        });
        Ok(())
    }

    pub fn verify_for(&self, request: &StoredRequest) -> Result<(), ControlError> {
        if !supported_schema(self.schema_version) {
            return Err(ControlError::UnsupportedSchema(self.schema_version));
        }
        if self.task_id != request.task.id || self.request_digest != request.request_digest {
            return Err(ControlError::Integrity(
                "mutable task state is not bound to the stored request".into(),
            ));
        }
        self.verify_history()?;
        self.verify_audit_events()?;
        self.verify_transition_audit_links()?;
        self.verify_workspace_transaction(request)
    }

    fn verify_history(&self) -> Result<(), ControlError> {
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

    fn verify_audit_events(&self) -> Result<(), ControlError> {
        let mut event_ids = std::collections::BTreeSet::new();
        for (index, entry) in self.audit_events.iter().enumerate() {
            if entry.sequence != index as u64 {
                return Err(ControlError::Integrity(format!(
                    "durable audit event {} is out of sequence",
                    entry.sequence
                )));
            }
            if entry.event_id.trim().is_empty() || !event_ids.insert(&entry.event_id) {
                return Err(ControlError::Integrity(
                    "durable audit event ids must be non-empty and unique".into(),
                ));
            }
            if entry.event.task_id() != self.task_id {
                return Err(ControlError::Integrity(
                    "durable audit event belongs to another task".into(),
                ));
            }
            let delivery_fields = [
                entry.delivered_at.is_some(),
                entry.record_sequence.is_some(),
                entry.record_hash.is_some(),
            ];
            if delivery_fields.iter().any(|value| *value)
                && !delivery_fields.iter().all(|value| *value)
            {
                return Err(ControlError::Integrity(
                    "durable audit delivery metadata is incomplete".into(),
                ));
            }
        }
        Ok(())
    }

    fn verify_transition_audit_links(&self) -> Result<(), ControlError> {
        if self.schema_version < OUTBOX_CONTROL_SCHEMA_VERSION {
            return Ok(());
        }
        for transition in &self.history {
            if transition.from == Some(transition.to) {
                continue;
            }
            let event_id = transition.audit_event_id.as_ref().ok_or_else(|| {
                ControlError::Integrity(format!(
                    "state transition {} has no durable audit event",
                    transition.revision
                ))
            })?;
            let expected = self
                .audit_events
                .iter()
                .find(|entry| &entry.event_id == event_id)
                .ok_or_else(|| {
                    ControlError::Integrity(format!(
                        "state transition {} references a missing audit event",
                        transition.revision
                    ))
                })?;
            if !matches!(
                expected.event,
                AuditEvent::TaskStatusChanged { from, to, ref detail, .. }
                    if Some(from) == transition.from
                        && to == transition.to
                        && detail == &transition.detail
            ) {
                return Err(ControlError::Integrity(format!(
                    "state transition {} audit event does not match",
                    transition.revision
                )));
            }
        }
        Ok(())
    }

    fn verify_workspace_transaction(&self, request: &StoredRequest) -> Result<(), ControlError> {
        match (
            request.requirements.workspace_mode,
            request.requirements.transaction.as_ref(),
            self.workspace_transaction.as_ref(),
        ) {
            (WorkspaceMode::Direct, None, None) => Ok(()),
            (WorkspaceMode::Transactional, Some(binding), Some(transaction)) => {
                if transaction.base_snapshot != binding.base_snapshot
                    || transaction.result_snapshot_id != binding.result_snapshot_id
                    || transaction.workspace_quota_bytes != request.task.limits.disk_write_bytes
                {
                    return Err(ControlError::Integrity(
                        "workspace transaction is not bound to its immutable request".into(),
                    ));
                }
                if let Some(result) = &transaction.result_snapshot {
                    if result.id != transaction.result_snapshot_id {
                        return Err(ControlError::Integrity(
                            "workspace result snapshot id does not match its binding".into(),
                        ));
                    }
                }
                if let Some(changeset) = &transaction.changeset {
                    if changeset.base != transaction.base_snapshot
                        || transaction.result_snapshot.as_ref() != Some(&changeset.result)
                    {
                        return Err(ControlError::Integrity(
                            "workspace changeset does not match its snapshots".into(),
                        ));
                    }
                }
                let captured =
                    transaction.result_snapshot.is_some() && transaction.changeset.is_some();
                match transaction.status {
                    WorkspaceTransactionStatus::Prepared | WorkspaceTransactionStatus::Aborted => {
                        if captured {
                            return Err(ControlError::Integrity(
                                "uncaptured workspace transaction contains a result".into(),
                            ));
                        }
                    }
                    WorkspaceTransactionStatus::ChangesCaptured
                    | WorkspaceTransactionStatus::Applying
                    | WorkspaceTransactionStatus::Applied => {
                        if !captured {
                            return Err(ControlError::Integrity(
                                "captured workspace transaction has no complete changeset".into(),
                            ));
                        }
                    }
                    WorkspaceTransactionStatus::RollingBack
                    | WorkspaceTransactionStatus::RolledBack => {}
                }
                Ok(())
            }
            _ => Err(ControlError::Integrity(
                "workspace mode, request binding, and durable transaction disagree".into(),
            )),
        }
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
