//! Sandbox execution backends for Agent Hypervisor.
//!
//! A [`Sandbox`] takes an admitted [`aghv_core::TaskSpec`] and executes its
//! command in an isolated environment, enforcing the spec's capability set
//! and resource limits. The isolation mechanism is backend-specific
//! (subprocess with OS-level restrictions, container, microVM, remote
//! worker).

pub mod backend;
pub mod error;

use aghv_core::{TaskId, TaskSpec};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use backend::local::LocalProcessSandbox;
pub use error::SandboxError;

/// The result of running a task to completion inside a sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub task_id: TaskId,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// True if the task was stopped for exceeding a resource limit.
    pub limit_exceeded: bool,
}

impl ExecutionReport {
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.limit_exceeded
    }
}

/// An isolated execution environment for a single task.
pub trait Sandbox: Send + Sync {
    /// Backend name for logs and audit records (e.g. `"local-process"`).
    fn backend_name(&self) -> &'static str;

    /// Run the task's command to completion and report the outcome.
    ///
    /// Implementations must enforce `spec.limits` and must not grant any
    /// access beyond `spec.capabilities`.
    fn execute(&self, spec: &TaskSpec) -> Result<ExecutionReport, SandboxError>;
}
