//! Core domain types for Agent Hypervisor.
//!
//! This crate defines the vocabulary shared by every other crate in the
//! workspace: [`capability::Capability`] grants, [`task::TaskSpec`]
//! descriptions of agent work, and [`limits::ResourceLimits`] applied to
//! sandboxed execution. It contains no I/O and no policy decisions.

pub mod capability;
pub mod error;
pub mod limits;
pub mod task;

pub use capability::{Capability, CapabilityKind, CapabilitySet};
pub use error::CoreError;
pub use limits::ResourceLimits;
pub use task::{Task, TaskId, TaskSpec, TaskStatus, TerminationReason};
