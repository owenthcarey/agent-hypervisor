//! Admission-bound execution plans.
//!
//! Sandboxes execute only an [`ExecutionPlan`], never a caller-controlled raw
//! task. The plan binds the task, policy, approval, and canonical workspace by
//! digest so those inputs cannot be swapped after admission.

use std::fs;
use std::path::{Path, PathBuf};

use aghv_core::{CapabilitySet, TaskSpec};
use aghv_policy::{Decision, Policy, PolicyEngine, PolicyEvaluation};
use aghv_snapshot::{FileSnapshotStore, SnapshotId, SnapshotRef};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Backend class and security properties that admission and approval bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendClass {
    SecureLocal,
    UnsafeLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MinimumSecurity {
    KernelEnforced,
    ExplicitlyUnsafe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    Direct,
    Transactional,
}

/// Immutable snapshot and staging locations bound into a transactional request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionBinding {
    pub snapshot_store: PathBuf,
    pub base_snapshot: SnapshotRef,
    pub result_snapshot_id: SnapshotId,
    /// Host-only staging directory used by backends without an in-memory
    /// transactional mount. It is never the caller's source workspace.
    pub work_directory: PathBuf,
}

/// Immutable execution properties included in the request digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequirements {
    pub backend: BackendClass,
    pub minimum_security: MinimumSecurity,
    pub workspace_mode: WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<Box<TransactionBinding>>,
    pub audit_log: Option<PathBuf>,
    pub control_store: Option<PathBuf>,
}

impl ExecutionRequirements {
    pub const fn secure_local() -> Self {
        Self {
            backend: BackendClass::SecureLocal,
            minimum_security: MinimumSecurity::KernelEnforced,
            workspace_mode: WorkspaceMode::Direct,
            transaction: None,
            audit_log: None,
            control_store: None,
        }
    }

    pub const fn unsafe_local() -> Self {
        Self {
            backend: BackendClass::UnsafeLocal,
            minimum_security: MinimumSecurity::ExplicitlyUnsafe,
            workspace_mode: WorkspaceMode::Direct,
            transaction: None,
            audit_log: None,
            control_store: None,
        }
    }

    pub fn with_evidence_paths(
        mut self,
        audit_log: impl Into<PathBuf>,
        control_store: Option<PathBuf>,
    ) -> Self {
        self.audit_log = Some(audit_log.into());
        self.control_store = control_store;
        self
    }

    pub fn with_transactional_workspace(mut self, transaction: TransactionBinding) -> Self {
        self.workspace_mode = WorkspaceMode::Transactional;
        self.transaction = Some(Box::new(transaction));
        self
    }

    fn validate(&self) -> Result<(), AdmissionError> {
        let compatible = matches!(
            (self.backend, self.minimum_security),
            (BackendClass::SecureLocal, MinimumSecurity::KernelEnforced)
                | (BackendClass::UnsafeLocal, MinimumSecurity::ExplicitlyUnsafe)
        );
        if !compatible {
            return Err(AdmissionError::InvalidTask(
                "backend class and minimum security requirement are incompatible".into(),
            ));
        }
        match (self.workspace_mode, &self.transaction) {
            (WorkspaceMode::Direct, None) => Ok(()),
            (WorkspaceMode::Transactional, Some(transaction)) => {
                if transaction.base_snapshot.id == transaction.result_snapshot_id {
                    return Err(AdmissionError::InvalidTask(
                        "base and result snapshot ids must differ".into(),
                    ));
                }
                Ok(())
            }
            _ => Err(AdmissionError::InvalidTask(
                "workspace mode and transaction binding are inconsistent".into(),
            )),
        }
    }
}

impl Default for ExecutionRequirements {
    fn default() -> Self {
        Self::secure_local()
    }
}

#[derive(Debug, Error)]
pub enum AdmissionError {
    #[error("invalid task: {0}")]
    InvalidTask(String),
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("workspace {path} is unavailable: {source}")]
    Workspace {
        path: String,
        source: std::io::Error,
    },
    #[error("task denied by policy: {0}")]
    Denied(String),
    #[error("task requires an approval bound to request {request_digest}")]
    ApprovalRequired { request_digest: String },
    #[error("approval does not match this task, policy, workspace, and execution requirements")]
    ApprovalMismatch,
    #[error("approval expired at {0}")]
    ApprovalExpired(DateTime<Utc>),
    #[error("failed to serialize admission input: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("snapshot error: {0}")]
    Snapshot(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub request_digest: String,
    pub approver: String,
    pub approved_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PreparedAdmission {
    spec: TaskSpec,
    policy: Policy,
    workspace: PathBuf,
    evaluation: PolicyEvaluation,
    task_digest: String,
    policy_digest: String,
    request_digest: String,
    requirements: ExecutionRequirements,
}

impl PreparedAdmission {
    pub fn prepare(
        spec: TaskSpec,
        policy: Policy,
        workspace: &Path,
    ) -> Result<Self, AdmissionError> {
        Self::prepare_with_requirements(spec, policy, workspace, ExecutionRequirements::default())
    }

    pub fn prepare_with_requirements(
        spec: TaskSpec,
        policy: Policy,
        workspace: &Path,
        mut requirements: ExecutionRequirements,
    ) -> Result<Self, AdmissionError> {
        spec.validate()
            .map_err(|error| AdmissionError::InvalidTask(error.to_string()))?;
        policy.validate().map_err(AdmissionError::InvalidPolicy)?;
        requirements.validate()?;
        let workspace =
            fs::canonicalize(workspace).map_err(|source| AdmissionError::Workspace {
                path: workspace.display().to_string(),
                source,
            })?;
        if !workspace.is_dir() {
            return Err(AdmissionError::InvalidTask(format!(
                "workspace {} is not a directory",
                workspace.display()
            )));
        }
        validate_transaction(&spec, &workspace, &mut requirements)?;

        let evaluation = PolicyEngine::new(policy.clone()).evaluate_detailed(&spec);
        let task_digest = digest_json(&spec)?;
        let policy_digest = digest_json(&policy)?;
        let request_digest =
            digest_json(&(&task_digest, &policy_digest, &workspace, &requirements))?;
        Ok(Self {
            spec,
            policy,
            workspace,
            evaluation,
            task_digest,
            policy_digest,
            request_digest,
            requirements,
        })
    }

    pub fn evaluation(&self) -> &PolicyEvaluation {
        &self.evaluation
    }

    pub fn task(&self) -> &TaskSpec {
        &self.spec
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn task_digest(&self) -> &str {
        &self.task_digest
    }

    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    pub fn requirements(&self) -> &ExecutionRequirements {
        &self.requirements
    }

    pub fn transaction(&self) -> Option<&TransactionBinding> {
        self.requirements.transaction.as_deref()
    }

    pub fn approve(&self, approver: impl Into<String>) -> ApprovalRecord {
        let approved_at = Utc::now();
        ApprovalRecord {
            request_digest: self.request_digest.clone(),
            approver: approver.into(),
            approved_at,
            expires_at: approved_at + chrono::TimeDelta::minutes(15),
        }
    }

    pub fn admit(self, approval: Option<ApprovalRecord>) -> Result<ExecutionPlan, AdmissionError> {
        let approval_required =
            matches!(self.evaluation.decision, Decision::RequireApproval { .. })
                || self.requirements.backend == BackendClass::UnsafeLocal;
        if let Decision::Deny { reason } = &self.evaluation.decision {
            return Err(AdmissionError::Denied(format!("{reason:?}")));
        }
        if approval_required {
            match &approval {
                Some(record) if record.request_digest == self.request_digest => {
                    if record.expires_at <= Utc::now() {
                        return Err(AdmissionError::ApprovalExpired(record.expires_at));
                    }
                    if record.approver.trim().is_empty()
                        || record.expires_at <= record.approved_at
                        || record.approved_at > Utc::now() + chrono::TimeDelta::minutes(5)
                    {
                        return Err(AdmissionError::ApprovalMismatch);
                    }
                }
                Some(_) => return Err(AdmissionError::ApprovalMismatch),
                None => {
                    return Err(AdmissionError::ApprovalRequired {
                        request_digest: self.request_digest,
                    })
                }
            }
        } else if approval.is_some() {
            return Err(AdmissionError::ApprovalMismatch);
        }

        let granted_capabilities = self.spec.capabilities.clone();
        let mut plan = ExecutionPlan {
            spec: self.spec,
            workspace: self.workspace,
            granted_capabilities,
            policy_name: self.policy.name,
            task_digest: self.task_digest,
            policy_digest: self.policy_digest,
            request_digest: self.request_digest,
            plan_digest: String::new(),
            evaluation: self.evaluation,
            approval,
            requirements: self.requirements,
        };
        plan.plan_digest = digest_json(&plan.digest_material())?;
        Ok(plan)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionPlan {
    spec: TaskSpec,
    workspace: PathBuf,
    granted_capabilities: CapabilitySet,
    policy_name: String,
    task_digest: String,
    policy_digest: String,
    request_digest: String,
    plan_digest: String,
    evaluation: PolicyEvaluation,
    approval: Option<ApprovalRecord>,
    requirements: ExecutionRequirements,
}

impl ExecutionPlan {
    pub fn spec(&self) -> &TaskSpec {
        &self.spec
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn capabilities(&self) -> &CapabilitySet {
        &self.granted_capabilities
    }

    pub fn policy_name(&self) -> &str {
        &self.policy_name
    }

    pub fn task_digest(&self) -> &str {
        &self.task_digest
    }

    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    pub fn evaluation(&self) -> &PolicyEvaluation {
        &self.evaluation
    }

    pub fn approval(&self) -> Option<&ApprovalRecord> {
        self.approval.as_ref()
    }

    pub fn requirements(&self) -> &ExecutionRequirements {
        &self.requirements
    }

    pub fn transaction(&self) -> Option<&TransactionBinding> {
        self.requirements.transaction.as_deref()
    }

    fn digest_material(
        &self,
    ) -> (
        &TaskSpec,
        &Path,
        &CapabilitySet,
        &str,
        &str,
        &str,
        &str,
        &PolicyEvaluation,
        &Option<ApprovalRecord>,
        &ExecutionRequirements,
    ) {
        (
            &self.spec,
            &self.workspace,
            &self.granted_capabilities,
            &self.policy_name,
            &self.task_digest,
            &self.policy_digest,
            &self.request_digest,
            &self.evaluation,
            &self.approval,
            &self.requirements,
        )
    }
}

fn digest_json(value: &impl Serialize) -> Result<String, serde_json::Error> {
    use std::fmt::Write as _;

    let bytes = serde_json::to_vec(value)?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().fold(
        String::with_capacity(digest.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    ))
}

fn validate_transaction(
    spec: &TaskSpec,
    workspace: &Path,
    requirements: &mut ExecutionRequirements,
) -> Result<(), AdmissionError> {
    let Some(transaction) = requirements.transaction.as_mut() else {
        return Ok(());
    };
    let store = FileSnapshotStore::open(&transaction.snapshot_store)
        .map_err(|error| AdmissionError::Snapshot(error.to_string()))?;
    transaction.snapshot_store = store.root().to_path_buf();
    let base = store
        .verify_ref(&transaction.base_snapshot)
        .map_err(|error| AdmissionError::Snapshot(error.to_string()))?;
    // Replays may deliberately reuse a snapshot from a prior task. The new
    // request still binds its exact id and tree digest.
    transaction.work_directory = canonical_directory(&transaction.work_directory)?;
    if transaction.snapshot_store.starts_with(workspace)
        || workspace.starts_with(&transaction.snapshot_store)
        || transaction.work_directory.starts_with(workspace)
        || workspace.starts_with(&transaction.work_directory)
    {
        return Err(AdmissionError::InvalidTask(
            "transaction storage and source workspace must be disjoint".into(),
        ));
    }
    if let Some(quota) = spec.limits.disk_write_bytes {
        let metadata_reserve = base.summary.entries.saturating_mul(4096);
        let required = base
            .summary
            .file_bytes
            .saturating_add(metadata_reserve)
            .saturating_add(1 << 20);
        if required > quota {
            return Err(AdmissionError::InvalidTask(format!(
                "workspace quota {quota} bytes cannot contain base snapshot requiring at least {required} bytes"
            )));
        }
    }
    Ok(())
}

fn canonical_directory(path: &Path) -> Result<PathBuf, AdmissionError> {
    fs::create_dir_all(path).map_err(|source| AdmissionError::Workspace {
        path: path.display().to_string(),
        source,
    })?;
    let canonical = fs::canonicalize(path).map_err(|source| AdmissionError::Workspace {
        path: path.display().to_string(),
        source,
    })?;
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use std::{env, fs};

    use aghv_core::{Capability, TaskId};
    use aghv_policy::{Rule, RuleAction};

    use super::*;

    fn policy(action: RuleAction) -> Policy {
        Policy::deny_by_default("test").with_rule(Rule::new(
            "workspace-read",
            Capability::FsRead("/workspace/**".into()),
            action,
        ))
    }

    fn spec() -> TaskSpec {
        TaskSpec::new("read", vec!["true".into()]).with_capabilities(
            [Capability::FsRead("/workspace/src/**".into())]
                .into_iter()
                .collect(),
        )
    }

    #[test]
    fn admitted_plan_is_digest_bound() {
        let prepared =
            PreparedAdmission::prepare(spec(), policy(RuleAction::Allow), &env::temp_dir())
                .unwrap();
        let plan = prepared.admit(None).unwrap();
        assert_eq!(plan.plan_digest().len(), 64);
        assert_eq!(plan.policy_name(), "test");
    }

    #[test]
    fn approval_cannot_be_reused_for_another_request() {
        let first = PreparedAdmission::prepare(
            spec(),
            policy(RuleAction::RequireApproval),
            &env::temp_dir(),
        )
        .unwrap();
        let approval = first.approve("operator");
        let mut changed = spec();
        changed.description = "different".into();
        let second = PreparedAdmission::prepare(
            changed,
            policy(RuleAction::RequireApproval),
            &env::temp_dir(),
        )
        .unwrap();
        assert!(matches!(
            second.admit(Some(approval)),
            Err(AdmissionError::ApprovalMismatch)
        ));
    }

    #[test]
    fn expired_approval_is_rejected() {
        let prepared = PreparedAdmission::prepare(
            spec(),
            policy(RuleAction::RequireApproval),
            &env::temp_dir(),
        )
        .unwrap();
        let mut approval = prepared.approve("operator");
        approval.expires_at = Utc::now() - chrono::TimeDelta::seconds(1);
        assert!(matches!(
            prepared.admit(Some(approval)),
            Err(AdmissionError::ApprovalExpired(_))
        ));
    }

    #[test]
    fn backend_requirements_are_digest_bound_and_unsafe_requires_approval() {
        let secure = PreparedAdmission::prepare_with_requirements(
            spec(),
            policy(RuleAction::Allow),
            &env::temp_dir(),
            ExecutionRequirements::secure_local(),
        )
        .unwrap();
        let unsafe_request = PreparedAdmission::prepare_with_requirements(
            secure.task().clone(),
            secure.policy().clone(),
            &env::temp_dir(),
            ExecutionRequirements::unsafe_local(),
        )
        .unwrap();
        assert_ne!(secure.request_digest(), unsafe_request.request_digest());
        assert!(matches!(
            unsafe_request.clone().admit(None),
            Err(AdmissionError::ApprovalRequired { .. })
        ));
        let approval = unsafe_request.approve("operator");
        assert!(unsafe_request.admit(Some(approval)).is_ok());
    }

    #[test]
    fn transactional_admission_binds_snapshots_and_rejects_an_undersized_quota() {
        let root = env::temp_dir().join(format!("aghv-executor-transaction-{}", TaskId::new()));
        let workspace = root.join("workspace");
        let work_directory = root.join("work");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src/input"), vec![0_u8; 8192]).unwrap();
        let task = spec();
        let store = FileSnapshotStore::open(root.join("snapshots")).unwrap();
        let base = store.capture(task.id, "base", &workspace).unwrap();
        let binding = TransactionBinding {
            snapshot_store: store.root().to_path_buf(),
            base_snapshot: SnapshotRef::from(&base),
            result_snapshot_id: SnapshotId::new(),
            work_directory,
        };
        let mut limited_task = task;
        limited_task.limits.disk_write_bytes = Some(4096);
        let result = PreparedAdmission::prepare_with_requirements(
            limited_task,
            policy(RuleAction::Allow),
            &workspace,
            ExecutionRequirements::secure_local().with_transactional_workspace(binding),
        );
        assert!(
            matches!(result, Err(AdmissionError::InvalidTask(message)) if message.contains("cannot contain base snapshot"))
        );
        let _ignored = fs::remove_dir_all(root);
    }
}
