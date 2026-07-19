//! In-memory snapshot store for tests and local development.

use std::collections::BTreeMap;

use aghv_core::TaskId;
use chrono::Utc;

use crate::{Snapshot, SnapshotError, SnapshotId, SnapshotStore};

/// Keeps all snapshots in process memory.
#[derive(Debug, Default)]
pub struct InMemorySnapshotStore {
    snapshots: BTreeMap<SnapshotId, Snapshot>,
}

impl InMemorySnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SnapshotStore for InMemorySnapshotStore {
    fn take(
        &mut self,
        task_id: TaskId,
        label: &str,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Result<SnapshotId, SnapshotError> {
        let id = SnapshotId::new();
        self.snapshots.insert(
            id,
            Snapshot {
                id,
                task_id,
                label: label.to_owned(),
                taken_at: Utc::now(),
                files,
            },
        );
        Ok(id)
    }

    fn get(&self, id: SnapshotId) -> Result<&Snapshot, SnapshotError> {
        self.snapshots.get(&id).ok_or(SnapshotError::NotFound(id))
    }

    fn list(&self, task_id: TaskId) -> Vec<&Snapshot> {
        let mut found: Vec<&Snapshot> = self
            .snapshots
            .values()
            .filter(|s| s.task_id == task_id)
            .collect();
        found.sort_by_key(|s| s.taken_at);
        found
    }

    fn remove(&mut self, id: SnapshotId) -> Result<(), SnapshotError> {
        self.snapshots
            .remove(&id)
            .map(|_| ())
            .ok_or(SnapshotError::NotFound(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(content: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([("main.rs".to_owned(), content.as_bytes().to_vec())])
    }

    #[test]
    fn take_and_get_round_trip() {
        let mut store = InMemorySnapshotStore::new();
        let task = TaskId::new();
        let id = store.take(task, "before-edit", files("v1")).unwrap();

        let snap = store.get(id).unwrap();
        assert_eq!(snap.label, "before-edit");
        assert_eq!(snap.files["main.rs"], b"v1");
    }

    #[test]
    fn list_is_scoped_to_task() {
        let mut store = InMemorySnapshotStore::new();
        let a = TaskId::new();
        let b = TaskId::new();
        store.take(a, "s1", files("1")).unwrap();
        store.take(a, "s2", files("2")).unwrap();
        store.take(b, "other", files("x")).unwrap();

        assert_eq!(store.list(a).len(), 2);
        assert_eq!(store.list(b).len(), 1);
    }

    #[test]
    fn remove_then_get_fails() {
        let mut store = InMemorySnapshotStore::new();
        let id = store.take(TaskId::new(), "s", files("1")).unwrap();
        store.remove(id).unwrap();
        assert!(matches!(store.get(id), Err(SnapshotError::NotFound(_))));
    }
}
