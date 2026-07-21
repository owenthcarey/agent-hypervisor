//! Durable local control plane for Agent Hypervisor.
//!
//! Requests are immutable and digest-bound. Mutable lifecycle state is stored
//! through locked, crash-durable atomic replacements. Local approval envelopes
//! are authenticated with a store-specific HMAC key kept outside sandboxes.
//! Security events use a durable transactional outbox so task state and the
//! global audit chain can be reconciled idempotently after any crash window.

mod approval;
mod model;
mod store;

pub use approval::LocalApprovalAuthority;
pub use model::{
    ApprovalDecision, ApprovalEnvelope, ArtifactDescriptor, ArtifactManifest, CancellationRequest,
    DurableAuditEntry, ExecutionLease, ExecutionOutcome, PersistedTask, StateTransition,
    StoredRequest, TaskState, TaskSummary, WorkspaceTransactionState, WorkspaceTransactionStatus,
    CONTROL_SCHEMA_VERSION,
};
pub use store::{
    AuditReconciliation, BackendSelectionAudit, ControlError, ControlStore, TaskLock,
    TaskVerification,
};
