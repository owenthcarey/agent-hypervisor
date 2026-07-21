//! Durable, content-addressed filesystem snapshots for transactional workspaces.
//!
//! Snapshot manifests contain only normalized relative paths and immutable
//! blob digests. Capture never follows symlinks, materialization refuses
//! special files, and every load re-verifies both the tree digest and all
//! referenced blobs.

mod diff;
mod fs;
mod store;

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use aghv_core::TaskId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use diff::diff_snapshots;
pub use fs::{inspect_tree, materialize_snapshot, reconcile_tree, TreeInspection};
pub use store::FileSnapshotStore;

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const CHANGESET_SCHEMA_VERSION: u32 = 1;

/// Unique identifier for a snapshot manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotId(Uuid);

impl SnapshotId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl FromStr for SnapshotId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self)
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRef {
    pub id: SnapshotId,
    pub root_digest: String,
}

impl From<&Snapshot> for SnapshotRef {
    fn from(snapshot: &Snapshot) -> Self {
        Self {
            id: snapshot.id,
            root_digest: snapshot.root_digest.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntryKind {
    Directory,
    File { blob_sha256: String },
    Symlink { target: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Slash-separated path relative to the workspace root. Empty is invalid.
    pub path: String,
    pub kind: EntryKind,
    /// Unix permission bits. Non-Unix capture uses conservative synthetic modes.
    pub mode: u32,
    /// File length or symlink-target byte length; zero for directories.
    pub size: u64,
}

impl SnapshotEntry {
    pub fn content_identity(&self) -> Option<(&str, u64)> {
        match &self.kind {
            EntryKind::File { blob_sha256 } => Some((blob_sha256, self.size)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub entries: u64,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub file_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub id: SnapshotId,
    pub task_id: TaskId,
    pub label: String,
    pub taken_at: DateTime<Utc>,
    pub root_digest: String,
    pub summary: SnapshotSummary,
    pub entries: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
    TypeChanged,
    ModeChanged,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathChange {
    pub kind: ChangeKind,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<SnapshotEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<SnapshotEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSummary {
    pub added: u64,
    pub removed: u64,
    pub modified: u64,
    pub type_changed: u64,
    pub mode_changed: u64,
    pub renamed: u64,
    pub resulting_file_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changeset {
    pub schema_version: u32,
    pub base: SnapshotRef,
    pub result: SnapshotRef,
    pub digest: String,
    pub summary: ChangeSummary,
    pub changes: Vec<PathChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub target: PathBuf,
    pub from_digest: String,
    pub to_digest: String,
    pub removed_paths: u64,
    pub written_paths: u64,
}

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot {0} not found")]
    NotFound(SnapshotId),
    #[error("snapshot already exists: {0}")]
    AlreadyExists(SnapshotId),
    #[error("snapshot I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("snapshot serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("snapshot integrity error: {0}")]
    Integrity(String),
    #[error("unsupported filesystem entry at {path}: {kind}")]
    UnsupportedEntry { path: PathBuf, kind: String },
    #[error("workspace changed: expected tree {expected}, found {actual}")]
    WorkspaceConflict { expected: String, actual: String },
}
