//! Task descriptions and lifecycle.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capability::CapabilitySet;
use crate::error::CoreError;
use crate::limits::ResourceLimits;

/// Unique identifier for a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TaskId(Uuid);

impl TaskId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl FromStr for TaskId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self)
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Lifecycle state of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Created but not yet admitted by policy.
    Pending,
    /// Blocked on a human approval gate.
    AwaitingApproval,
    /// Admitted and approved, but not yet leased by an executor.
    Ready,
    /// Currently executing in a sandbox.
    Running,
    /// Finished successfully.
    Completed,
    /// Finished with an error or limit violation.
    Failed,
    /// Stopped by the operator or a policy decision.
    Cancelled,
}

/// Why an executing task stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TerminationReason {
    Exit(i32),
    Signal(i32),
    WallTimeExceeded,
    Cancelled,
}

impl TaskStatus {
    /// Whether a transition from `self` to `next` is legal.
    pub fn can_transition_to(self, next: TaskStatus) -> bool {
        use TaskStatus::{AwaitingApproval, Cancelled, Completed, Failed, Pending, Ready, Running};
        matches!(
            (self, next),
            (
                Pending,
                AwaitingApproval | Ready | Running | Failed | Cancelled
            ) | (AwaitingApproval, Ready | Running | Failed | Cancelled)
                | (Ready, AwaitingApproval | Running | Failed | Cancelled)
                | (Running, Completed | Failed | Cancelled)
        )
    }

    /// Whether the task has reached a terminal state.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// A declarative description of work an agent wants to perform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub id: TaskId,
    /// Human-readable summary of the task's intent.
    pub description: String,
    /// The command the agent will run inside the sandbox.
    pub command: Vec<String>,
    /// Capabilities requested for this task.
    pub capabilities: CapabilitySet,
    /// Resource limits to enforce.
    pub limits: ResourceLimits,
    /// Free-form metadata (agent name, session id, etc.).
    pub metadata: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
}

impl TaskSpec {
    pub fn new(description: impl Into<String>, command: Vec<String>) -> Self {
        Self {
            id: TaskId::new(),
            description: description.into(),
            command,
            capabilities: CapabilitySet::new(),
            limits: ResourceLimits::default(),
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
        }
    }

    pub fn with_capabilities(mut self, capabilities: CapabilitySet) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Validate all untrusted task inputs before policy evaluation.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.command.is_empty() || self.command[0].is_empty() {
            return Err(CoreError::InvalidTask("command must not be empty".into()));
        }
        if self.command.iter().any(|argument| argument.contains('\0')) {
            return Err(CoreError::InvalidTask(
                "command arguments may not contain NUL bytes".into(),
            ));
        }
        self.capabilities.validate()?;
        self.limits.validate()
    }
}

/// A task plus its current lifecycle state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub spec: TaskSpec,
    pub status: TaskStatus,
    pub updated_at: DateTime<Utc>,
}

impl Task {
    pub fn new(spec: TaskSpec) -> Self {
        Self {
            spec,
            status: TaskStatus::Pending,
            updated_at: Utc::now(),
        }
    }

    /// Transition to `next`, rejecting illegal transitions.
    pub fn transition(&mut self, next: TaskStatus) -> Result<(), CoreError> {
        if !self.status.can_transition_to(next) {
            return Err(CoreError::InvalidTransition {
                from: self.status,
                to: next,
            });
        }
        self.status = next;
        self.updated_at = Utc::now();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task() -> Task {
        Task::new(TaskSpec::new("test", vec!["echo".into(), "hi".into()]))
    }

    #[test]
    fn happy_path_transitions() {
        let mut t = task();
        t.transition(TaskStatus::Running).unwrap();
        t.transition(TaskStatus::Completed).unwrap();
        assert!(t.status.is_terminal());
    }

    #[test]
    fn approval_gate_path() {
        let mut t = task();
        t.transition(TaskStatus::AwaitingApproval).unwrap();
        t.transition(TaskStatus::Ready).unwrap();
        t.transition(TaskStatus::Running).unwrap();
    }

    #[test]
    fn terminal_states_are_final() {
        let mut t = task();
        t.transition(TaskStatus::Cancelled).unwrap();
        assert!(t.transition(TaskStatus::Running).is_err());
    }

    #[test]
    fn cannot_complete_without_running() {
        let mut t = task();
        assert!(t.transition(TaskStatus::Completed).is_err());
    }

    #[test]
    fn task_input_validation_rejects_empty_commands() {
        assert!(TaskSpec::new("empty", vec![]).validate().is_err());
    }
}
