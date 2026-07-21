//! Fail-closed execution backends and process supervision.

pub mod backend;
pub mod error;
mod supervisor;

use aghv_core::{CapabilityKind, TaskId};
use aghv_executor::ExecutionPlan;
use aghv_snapshot::SnapshotRef;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use aghv_core::TerminationReason;
pub use backend::linux::{run_sandbox_init, LinuxSandbox};
pub use backend::unsafe_local::UnsafeLocalProcessSandbox;
pub use error::SandboxError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    KernelEnforced,
    Unsafe,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendSupport {
    pub backend: String,
    pub security_level: SecurityLevel,
    pub available: bool,
    pub unsupported_capabilities: Vec<CapabilityKind>,
    pub unsupported_limits: Vec<String>,
    pub plan_rejections: Vec<String>,
    pub notes: Vec<String>,
}

impl BackendSupport {
    pub fn can_execute(&self) -> bool {
        self.available
            && self.unsupported_capabilities.is_empty()
            && self.unsupported_limits.is_empty()
            && self.plan_rejections.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub task_id: TaskId,
    pub backend: String,
    pub termination: TerminationReason,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_snapshot: Option<SnapshotRef>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionDirective {
    Continue,
    Cancel,
}

/// Called by process supervision while a task runs. Durable control planes use
/// this hook for lease heartbeats and cancellation without exposing their
/// storage implementation to sandbox backends.
pub trait ExecutionControl: Send + Sync {
    /// Record the OS process group as soon as the supervised child starts.
    fn started(&self, process_group: u32) -> Result<(), String>;

    fn checkpoint(&self) -> Result<ExecutionDirective, String>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopExecutionControl;

impl ExecutionControl for NoopExecutionControl {
    fn started(&self, _process_group: u32) -> Result<(), String> {
        Ok(())
    }

    fn checkpoint(&self) -> Result<ExecutionDirective, String> {
        Ok(ExecutionDirective::Continue)
    }
}

impl ExecutionReport {
    pub fn exit_code(&self) -> Option<i32> {
        match self.termination {
            TerminationReason::Exit(code) => Some(code),
            _ => None,
        }
    }

    pub fn limit_exceeded(&self) -> bool {
        matches!(self.termination, TerminationReason::WallTimeExceeded)
    }

    pub fn succeeded(&self) -> bool {
        self.termination == TerminationReason::Exit(0)
    }
}

pub trait Sandbox: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn support(&self, plan: &ExecutionPlan) -> BackendSupport;
    fn execute_controlled(
        &self,
        plan: &ExecutionPlan,
        control: &dyn ExecutionControl,
    ) -> Result<ExecutionReport, SandboxError>;

    fn execute(&self, plan: &ExecutionPlan) -> Result<ExecutionReport, SandboxError> {
        self.execute_controlled(plan, &NoopExecutionControl)
    }
}
