use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aghv_core::TaskId;
use chrono::Utc;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::fs::{scan_tree, validate_snapshot};
use crate::{
    diff_snapshots, reconcile_tree, ApplyReport, Changeset, EntryKind, Snapshot, SnapshotError,
    SnapshotId, SnapshotRef, SNAPSHOT_SCHEMA_VERSION,
};

const BLOBS_DIRECTORY: &str = "blobs";
const SNAPSHOTS_DIRECTORY: &str = "snapshots";

#[derive(Debug, Clone)]
pub struct FileSnapshotStore {
    root: PathBuf,
    blobs: PathBuf,
    snapshots: PathBuf,
}

impl FileSnapshotStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SnapshotError> {
        let requested = path.as_ref();
        reject_symlink(requested)?;
        fs::create_dir_all(requested).map_err(|source| io_error(requested, source))?;
        secure_directory(requested)?;
        let root = fs::canonicalize(requested).map_err(|source| io_error(requested, source))?;
        let blobs = root.join(BLOBS_DIRECTORY);
        let snapshots = root.join(SNAPSHOTS_DIRECTORY);
        for directory in [&blobs, &snapshots] {
            reject_symlink(directory)?;
            fs::create_dir_all(directory).map_err(|source| io_error(directory, source))?;
            secure_directory(directory)?;
        }
        Ok(Self {
            root,
            blobs,
            snapshots,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_directory(&self) -> &Path {
        &self.blobs
    }

    pub fn capture(
        &self,
        task_id: TaskId,
        label: &str,
        workspace: &Path,
    ) -> Result<Snapshot, SnapshotError> {
        self.capture_with_id(SnapshotId::new(), task_id, label, workspace)
    }

    pub fn capture_with_id(
        &self,
        id: SnapshotId,
        task_id: TaskId,
        label: &str,
        workspace: &Path,
    ) -> Result<Snapshot, SnapshotError> {
        if label.trim().is_empty() {
            return Err(SnapshotError::Integrity(
                "snapshot label must not be empty".into(),
            ));
        }
        let manifest_path = self.snapshot_path(id);
        if manifest_path.exists() {
            return Err(SnapshotError::AlreadyExists(id));
        }
        let (tree, sources) = scan_tree(workspace)?;
        for source in sources {
            self.persist_blob(&source.path, &source.digest)?;
        }
        let snapshot = Snapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            id,
            task_id,
            label: label.trim().to_owned(),
            taken_at: Utc::now(),
            root_digest: tree.root_digest,
            summary: tree.summary,
            entries: tree.entries,
        };
        self.verify(&snapshot)?;
        write_json_new(&manifest_path, &snapshot)?;
        sync_directory(&self.snapshots)?;
        Ok(snapshot)
    }

    pub fn load(&self, id: SnapshotId) -> Result<Snapshot, SnapshotError> {
        let path = self.snapshot_path(id);
        let snapshot: Snapshot = read_json(&path).map_err(|error| match error {
            SnapshotError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                SnapshotError::NotFound(id)
            }
            other => other,
        })?;
        if snapshot.id != id {
            return Err(SnapshotError::Integrity(format!(
                "snapshot manifest {} contains a different id",
                path.display()
            )));
        }
        self.verify(&snapshot)?;
        Ok(snapshot)
    }

    pub fn verify_ref(&self, expected: &SnapshotRef) -> Result<Snapshot, SnapshotError> {
        let snapshot = self.load(expected.id)?;
        if snapshot.root_digest != expected.root_digest {
            return Err(SnapshotError::Integrity(format!(
                "snapshot {} does not match its bound root digest",
                expected.id
            )));
        }
        Ok(snapshot)
    }

    pub fn verify(&self, snapshot: &Snapshot) -> Result<(), SnapshotError> {
        validate_snapshot(snapshot)?;
        for entry in &snapshot.entries {
            let EntryKind::File { blob_sha256 } = &entry.kind else {
                continue;
            };
            let path = self.blobs.join(blob_sha256);
            let (actual_digest, actual_size) = hash_file_no_follow(&path)?;
            if actual_digest != *blob_sha256 || actual_size != entry.size {
                return Err(SnapshotError::Integrity(format!(
                    "blob {blob_sha256} does not match snapshot path {:?}",
                    entry.path
                )));
            }
            verify_secure_file(&path)?;
        }
        Ok(())
    }

    pub fn list(&self, task_id: TaskId) -> Result<Vec<Snapshot>, SnapshotError> {
        let mut snapshots = Vec::new();
        for entry in
            fs::read_dir(&self.snapshots).map_err(|source| io_error(&self.snapshots, source))?
        {
            let entry = entry.map_err(|source| io_error(&self.snapshots, source))?;
            if !entry
                .file_type()
                .map_err(|source| io_error(&entry.path(), source))?
                .is_file()
            {
                continue;
            }
            let entry_path = entry.path();
            let Some(stem) = entry_path.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            let Ok(id) = stem.parse::<SnapshotId>() else {
                continue;
            };
            let snapshot = self.load(id)?;
            if snapshot.task_id == task_id {
                snapshots.push(snapshot);
            }
        }
        snapshots.sort_by_key(|snapshot| snapshot.taken_at);
        Ok(snapshots)
    }

    pub fn diff(
        &self,
        base: &SnapshotRef,
        result: &SnapshotRef,
    ) -> Result<Changeset, SnapshotError> {
        let base = self.verify_ref(base)?;
        let result = self.verify_ref(result)?;
        Ok(diff_snapshots(&base, &result))
    }

    pub fn materialize(
        &self,
        snapshot: &SnapshotRef,
        target: &Path,
    ) -> Result<ApplyReport, SnapshotError> {
        let snapshot = self.verify_ref(snapshot)?;
        crate::materialize_snapshot(&snapshot, &self.blobs, target)
    }

    pub fn reconcile(
        &self,
        snapshot: &SnapshotRef,
        target: &Path,
        expected_digest: Option<&str>,
    ) -> Result<ApplyReport, SnapshotError> {
        let snapshot = self.verify_ref(snapshot)?;
        reconcile_tree(&snapshot, &self.blobs, target, expected_digest)
    }

    pub fn remove_manifest(&self, id: SnapshotId) -> Result<(), SnapshotError> {
        let path = self.snapshot_path(id);
        fs::remove_file(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                SnapshotError::NotFound(id)
            } else {
                io_error(&path, error)
            }
        })?;
        sync_directory(&self.snapshots)
    }

    fn snapshot_path(&self, id: SnapshotId) -> PathBuf {
        self.snapshots.join(format!("{id}.json"))
    }

    fn persist_blob(&self, source: &Path, expected_digest: &str) -> Result<(), SnapshotError> {
        let destination = self.blobs.join(expected_digest);
        if destination.exists() {
            let (digest, _) = hash_file_no_follow(&destination)?;
            if digest != expected_digest {
                return Err(SnapshotError::Integrity(format!(
                    "existing blob {expected_digest} is corrupt"
                )));
            }
            verify_secure_file(&destination)?;
            return Ok(());
        }
        let temporary = self.blobs.join(format!(".new-{}", Uuid::new_v4()));
        let result = (|| {
            let mut input = open_read_no_follow(source)?;
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            configure_secure_create(&mut options);
            let mut output = options
                .open(&temporary)
                .map_err(|error| io_error(&temporary, error))?;
            let mut hasher = Sha256::new();
            let mut buffer = [0_u8; 16 * 1024];
            loop {
                let read = input
                    .read(&mut buffer)
                    .map_err(|error| io_error(source, error))?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                output
                    .write_all(&buffer[..read])
                    .map_err(|error| io_error(&temporary, error))?;
            }
            let digest = hex_encode(&hasher.finalize());
            if digest != expected_digest {
                return Err(SnapshotError::Integrity(format!(
                    "source file {} changed while snapshotting",
                    source.display()
                )));
            }
            secure_file(&output, &temporary)?;
            output
                .sync_all()
                .map_err(|error| io_error(&temporary, error))?;
            match fs::hard_link(&temporary, &destination) {
                Ok(()) => sync_directory(&self.blobs),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let (existing, _) = hash_file_no_follow(&destination)?;
                    if existing == expected_digest {
                        Ok(())
                    } else {
                        Err(SnapshotError::Integrity(format!(
                            "concurrently created blob {expected_digest} is corrupt"
                        )))
                    }
                }
                Err(error) => Err(io_error(&destination, error)),
            }
        })();
        let _ignored = fs::remove_file(&temporary);
        result
    }
}

fn reject_symlink(path: &Path) -> Result<(), SnapshotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(SnapshotError::Integrity(
            format!("snapshot path {} may not be a symlink", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error(path, source)),
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, SnapshotError> {
    let mut file = open_read_no_follow(path)?;
    verify_secure_file(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    serde_json::from_slice(&bytes).map_err(SnapshotError::from)
}

fn write_json_new(path: &Path, value: &impl serde::Serialize) -> Result<(), SnapshotError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let parent = path.parent().ok_or_else(|| {
        SnapshotError::Integrity(format!("snapshot path {} has no parent", path.display()))
    })?;
    let temporary = parent.join(format!(".manifest-{}", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    configure_secure_create(&mut options);
    let result = (|| {
        let mut file = options
            .open(&temporary)
            .map_err(|error| io_error(&temporary, error))?;
        file.write_all(&bytes)
            .map_err(|source| io_error(&temporary, source))?;
        secure_file(&file, &temporary)?;
        file.sync_all()
            .map_err(|source| io_error(&temporary, source))?;
        fs::hard_link(&temporary, path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                let id = path
                    .file_stem()
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_else(SnapshotId::new);
                SnapshotError::AlreadyExists(id)
            } else {
                io_error(path, error)
            }
        })?;
        sync_directory(parent)
    })();
    let _ignored = fs::remove_file(temporary);
    result
}

fn open_read_no_follow(path: &Path) -> Result<File, SnapshotError> {
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    options.open(path).map_err(|source| io_error(path, source))
}

fn hash_file_no_follow(path: &Path) -> Result<(String, u64), SnapshotError> {
    let mut file = open_read_no_follow(path)?;
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    if !metadata.is_file() {
        return Err(SnapshotError::Integrity(format!(
            "snapshot blob {} is not a regular file",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| io_error(path, source))?;
        if read == 0 {
            break;
        }
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        hasher.update(&buffer[..read]);
    }
    Ok((hex_encode(&hasher.finalize()), size))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    )
}

#[cfg(unix)]
fn configure_secure_create(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_secure_create(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn configure_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn secure_file(file: &File, path: &Path) -> Result<(), SnapshotError> {
    use std::os::fd::AsRawFd as _;

    // SAFETY: file owns a live descriptor and the mode contains permission bits only.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_file(_file: &File, _path: &Path) -> Result<(), SnapshotError> {
    Ok(())
}

#[cfg(unix)]
fn verify_secure_file(path: &Path) -> Result<(), SnapshotError> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = fs::symlink_metadata(path).map_err(|source| io_error(path, source))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(SnapshotError::Integrity(format!(
            "snapshot file {} is not a mode-0600 regular file",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_secure_file(path: &Path) -> Result<(), SnapshotError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| io_error(path, source))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(SnapshotError::Integrity(format!(
            "snapshot file {} is not a regular file",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> Result<(), SnapshotError> {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|source| io_error(path, source))
}

#[cfg(not(unix))]
fn secure_directory(_path: &Path) -> Result<(), SnapshotError> {
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), SnapshotError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io_error(path, source))
}

fn io_error(path: &Path, source: std::io::Error) -> SnapshotError {
    SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-snapshot-store-{}-{name}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    #[test]
    fn durable_snapshot_round_trip_and_diff() {
        let root = temporary_root("round-trip");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("file"), b"one").unwrap();
        let task_id = TaskId::new();
        let store = FileSnapshotStore::open(root.join("store")).unwrap();
        let base = store.capture(task_id, "base", &workspace).unwrap();
        fs::write(workspace.join("file"), b"two").unwrap();
        fs::write(workspace.join("added"), b"new").unwrap();
        let result = store.capture(task_id, "result", &workspace).unwrap();
        drop(store);

        let reopened = FileSnapshotStore::open(root.join("store")).unwrap();
        assert_eq!(reopened.load(base.id).unwrap(), base);
        let changes = reopened
            .diff(&SnapshotRef::from(&base), &SnapshotRef::from(&result))
            .unwrap();
        assert_eq!(changes.summary.added, 1);
        assert_eq!(changes.summary.modified, 1);
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn blob_tampering_is_detected() {
        let root = temporary_root("tamper");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("file"), b"one").unwrap();
        let store = FileSnapshotStore::open(root.join("store")).unwrap();
        let snapshot = store.capture(TaskId::new(), "base", &workspace).unwrap();
        let EntryKind::File {
            blob_sha256: digest,
        } = &snapshot.entries[0].kind
        else {
            panic!("expected file");
        };
        fs::write(store.blob_directory().join(digest), b"bad").unwrap();
        assert!(matches!(
            store.load(snapshot.id),
            Err(SnapshotError::Integrity(_))
        ));
        let _ignored = fs::remove_dir_all(root);
    }
}
