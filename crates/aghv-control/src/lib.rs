//! Durable local control plane for Agent Hypervisor.
//!
//! Requests are immutable and digest-bound. Mutable lifecycle state is stored
//! through locked, crash-durable atomic replacements. Local approval envelopes
//! are authenticated with a store-specific HMAC key kept outside sandboxes.

mod approval;
mod model;
mod store;

pub use approval::LocalApprovalAuthority;
pub use model::{
    ApprovalDecision, ApprovalEnvelope, CancellationRequest, ExecutionLease, ExecutionOutcome,
    PersistedTask, StateTransition, StoredRequest, TaskState, TaskSummary, CONTROL_SCHEMA_VERSION,
};
pub use store::{ControlError, ControlStore, TaskLock};
