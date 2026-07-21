use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ChangeKind, ChangeSummary, Changeset, EntryKind, PathChange, Snapshot, SnapshotEntry,
    SnapshotRef, CHANGESET_SCHEMA_VERSION,
};

pub fn diff_snapshots(base: &Snapshot, result: &Snapshot) -> Changeset {
    let before: BTreeMap<&str, &SnapshotEntry> = base
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let after: BTreeMap<&str, &SnapshotEntry> = result
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();

    let removed: Vec<&SnapshotEntry> = before
        .iter()
        .filter(|(path, _)| !after.contains_key(**path))
        .map(|(_, entry)| *entry)
        .collect();
    let added: Vec<&SnapshotEntry> = after
        .iter()
        .filter(|(path, _)| !before.contains_key(**path))
        .map(|(_, entry)| *entry)
        .collect();
    let renames = unique_file_renames(&removed, &added);
    let renamed_from: BTreeSet<String> = renames.iter().map(|(from, _)| from.clone()).collect();
    let renamed_to: BTreeSet<String> = renames.iter().map(|(_, to)| to.clone()).collect();

    let mut changes = Vec::new();
    for (from, to) in renames {
        let old = before[from.as_str()];
        let new = after[to.as_str()];
        changes.push(PathChange {
            kind: ChangeKind::Renamed,
            path: to,
            from_path: Some(from),
            before: Some(old.clone()),
            after: Some(new.clone()),
        });
    }

    let paths: BTreeSet<&str> = before.keys().chain(after.keys()).copied().collect();
    for path in paths {
        if renamed_from.contains(path) || renamed_to.contains(path) {
            continue;
        }
        match (before.get(path), after.get(path)) {
            (None, Some(entry)) => changes.push(PathChange {
                kind: ChangeKind::Added,
                path: path.to_owned(),
                from_path: None,
                before: None,
                after: Some((*entry).clone()),
            }),
            (Some(entry), None) => changes.push(PathChange {
                kind: ChangeKind::Removed,
                path: path.to_owned(),
                from_path: None,
                before: Some((*entry).clone()),
                after: None,
            }),
            (Some(old), Some(new)) if old != new => {
                let kind = classify_change(old, new);
                changes.push(PathChange {
                    kind,
                    path: path.to_owned(),
                    from_path: None,
                    before: Some((*old).clone()),
                    after: Some((*new).clone()),
                });
            }
            _ => {}
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));

    let mut summary = ChangeSummary {
        resulting_file_bytes: result.summary.file_bytes,
        ..ChangeSummary::default()
    };
    for change in &changes {
        match change.kind {
            ChangeKind::Added => summary.added += 1,
            ChangeKind::Removed => summary.removed += 1,
            ChangeKind::Modified => summary.modified += 1,
            ChangeKind::TypeChanged => summary.type_changed += 1,
            ChangeKind::ModeChanged => summary.mode_changed += 1,
            ChangeKind::Renamed => summary.renamed += 1,
        }
    }
    let base_ref = SnapshotRef::from(base);
    let result_ref = SnapshotRef::from(result);
    let digest = digest_json(&(&base_ref, &result_ref, &changes));
    Changeset {
        schema_version: CHANGESET_SCHEMA_VERSION,
        base: base_ref,
        result: result_ref,
        digest,
        summary,
        changes,
    }
}

fn unique_file_renames(
    removed: &[&SnapshotEntry],
    added: &[&SnapshotEntry],
) -> Vec<(String, String)> {
    let mut old_by_content = BTreeMap::<(&str, u64), Vec<&str>>::new();
    let mut new_by_content = BTreeMap::<(&str, u64), Vec<&str>>::new();
    for entry in removed {
        if let Some(identity) = entry.content_identity() {
            old_by_content
                .entry(identity)
                .or_default()
                .push(&entry.path);
        }
    }
    for entry in added {
        if let Some(identity) = entry.content_identity() {
            new_by_content
                .entry(identity)
                .or_default()
                .push(&entry.path);
        }
    }
    old_by_content
        .iter()
        .filter_map(|(identity, old)| {
            let new = new_by_content.get(identity)?;
            (old.len() == 1 && new.len() == 1).then(|| (old[0].to_owned(), new[0].to_owned()))
        })
        .collect()
}

fn classify_change(old: &SnapshotEntry, new: &SnapshotEntry) -> ChangeKind {
    if !same_entry_type(&old.kind, &new.kind) {
        ChangeKind::TypeChanged
    } else if old.kind == new.kind && old.size == new.size && old.mode != new.mode {
        ChangeKind::ModeChanged
    } else {
        ChangeKind::Modified
    }
}

const fn same_entry_type(left: &EntryKind, right: &EntryKind) -> bool {
    matches!(
        (left, right),
        (EntryKind::Directory, EntryKind::Directory)
            | (EntryKind::File { .. }, EntryKind::File { .. })
            | (EntryKind::Symlink { .. }, EntryKind::Symlink { .. })
    )
}

fn digest_json(value: &impl Serialize) -> String {
    use std::fmt::Write as _;

    let bytes = serde_json::to_vec(value).expect("changeset digest material is serializable");
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::{SnapshotId, SnapshotSummary, SNAPSHOT_SCHEMA_VERSION};

    fn snapshot(entries: Vec<SnapshotEntry>) -> Snapshot {
        Snapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            id: SnapshotId::new(),
            task_id: aghv_core::TaskId::new(),
            label: "test".into(),
            taken_at: Utc::now(),
            root_digest: "a".repeat(64),
            summary: SnapshotSummary::default(),
            entries,
        }
    }

    fn file(path: &str, digest: &str, mode: u32) -> SnapshotEntry {
        SnapshotEntry {
            path: path.into(),
            kind: EntryKind::File {
                blob_sha256: digest.repeat(64),
            },
            mode,
            size: 1,
        }
    }

    #[test]
    fn detects_unique_renames_and_mode_changes() {
        let base = snapshot(vec![file("old", "a", 0o644), file("mode", "b", 0o644)]);
        let result = snapshot(vec![file("new", "a", 0o644), file("mode", "b", 0o755)]);
        let changes = diff_snapshots(&base, &result);
        assert_eq!(changes.summary.renamed, 1);
        assert_eq!(changes.summary.mode_changed, 1);
        assert_eq!(changes.changes.len(), 2);
    }
}
