//! Snapshot, rollback, and replay support for Agent Hypervisor.
//!
//! A [`SnapshotStore`] captures the state a task can mutate (today: a set of
//! workspace files) before and during execution, so operators can roll back
//! unwanted changes or replay a task from a known-good state. Backends for
//! filesystem copy-on-write and container/microVM checkpoints will implement
//! the same [`SnapshotStore`] trait.

pub mod memory;

use std::collections::BTreeMap;
use std::fmt;

use aghv_core::TaskId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use memory::InMemorySnapshotStore;

/// Unique identifier for a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotId(Uuid);

impl SnapshotId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A captured task state.
///
/// The state model is intentionally simple for now: a map of workspace paths
/// to file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub task_id: TaskId,
    pub label: String,
    pub taken_at: DateTime<Utc>,
    pub files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot {0} not found")]
    NotFound(SnapshotId),

    #[error("snapshot storage error: {0}")]
    Storage(String),
}

/// Storage for task snapshots.
pub trait SnapshotStore: Send + Sync {
    /// Capture `files` as a new snapshot for `task_id`.
    fn take(
        &mut self,
        task_id: TaskId,
        label: &str,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Result<SnapshotId, SnapshotError>;

    /// Fetch a snapshot for inspection or restoration.
    fn get(&self, id: SnapshotId) -> Result<&Snapshot, SnapshotError>;

    /// List all snapshots for a task, oldest first.
    fn list(&self, task_id: TaskId) -> Vec<&Snapshot>;

    /// Delete a snapshot.
    fn remove(&mut self, id: SnapshotId) -> Result<(), SnapshotError>;
}
