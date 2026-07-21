use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    ApplyReport, EntryKind, Snapshot, SnapshotEntry, SnapshotError, SnapshotSummary,
    SNAPSHOT_SCHEMA_VERSION,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeInspection {
    pub root_digest: String,
    pub summary: SnapshotSummary,
    pub entries: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct FileSource {
    pub path: PathBuf,
    pub digest: String,
}

pub fn inspect_tree(root: &Path) -> Result<TreeInspection, SnapshotError> {
    scan_tree(root).map(|(inspection, _)| inspection)
}

pub(crate) fn scan_tree(root: &Path) -> Result<(TreeInspection, Vec<FileSource>), SnapshotError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| io_error(root, source))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(SnapshotError::Integrity(format!(
            "workspace root {} must be a real directory",
            root.display()
        )));
    }
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    scan_directory(root, root, &mut entries, &mut sources)?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    validate_entries(&entries)?;
    let summary = summarize(&entries);
    let root_digest = tree_digest(&entries)?;
    Ok((
        TreeInspection {
            root_digest,
            summary,
            entries,
        },
        sources,
    ))
}

fn scan_directory(
    root: &Path,
    directory: &Path,
    entries: &mut Vec<SnapshotEntry>,
    sources: &mut Vec<FileSource>,
) -> Result<(), SnapshotError> {
    let mut children = fs::read_dir(directory)
        .map_err(|source| io_error(directory, source))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| io_error(directory, source))?;
    children.sort_by_key(fs::DirEntry::file_name);
    for child in children {
        let absolute = child.path();
        let relative = absolute.strip_prefix(root).map_err(|_| {
            SnapshotError::Integrity(format!(
                "captured path {} escaped workspace {}",
                absolute.display(),
                root.display()
            ))
        })?;
        let path = normalized_relative(relative)?;
        let metadata =
            fs::symlink_metadata(&absolute).map_err(|source| io_error(&absolute, source))?;
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            entries.push(SnapshotEntry {
                path,
                kind: EntryKind::Directory,
                mode: permission_mode(&metadata),
                size: 0,
            });
            scan_directory(root, &absolute, entries, sources)?;
        } else if file_type.is_file() {
            let (digest, size) = hash_file(&absolute)?;
            entries.push(SnapshotEntry {
                path,
                kind: EntryKind::File {
                    blob_sha256: digest.clone(),
                },
                mode: permission_mode(&metadata),
                size,
            });
            sources.push(FileSource {
                path: absolute,
                digest,
            });
        } else if file_type.is_symlink() {
            let target = fs::read_link(&absolute).map_err(|source| io_error(&absolute, source))?;
            let target = target.to_str().ok_or_else(|| {
                SnapshotError::Integrity(format!(
                    "symlink {} has a non-UTF-8 target",
                    absolute.display()
                ))
            })?;
            entries.push(SnapshotEntry {
                path,
                kind: EntryKind::Symlink {
                    target: target.to_owned(),
                },
                mode: 0o777,
                size: u64::try_from(target.len()).unwrap_or(u64::MAX),
            });
        } else {
            return Err(SnapshotError::UnsupportedEntry {
                path: absolute,
                kind: "device, socket, or FIFO".into(),
            });
        }
    }
    Ok(())
}

pub fn materialize_snapshot(
    snapshot: &Snapshot,
    blob_directory: &Path,
    target: &Path,
) -> Result<ApplyReport, SnapshotError> {
    if target.exists() {
        let current = inspect_tree(target)?;
        if !current.entries.is_empty() {
            return Err(SnapshotError::Integrity(format!(
                "materialization target {} is not empty",
                target.display()
            )));
        }
    } else {
        fs::create_dir_all(target).map_err(|source| io_error(target, source))?;
    }
    let empty = inspect_tree(target)?.root_digest;
    reconcile_tree(snapshot, blob_directory, target, Some(&empty))
}

/// Reconcile `target` to exactly match `snapshot`.
///
/// Individual files are atomically replaced and every operation is idempotent.
/// A caller can therefore durably record an apply intent before calling this
/// function and safely resume it after a process crash.
pub fn reconcile_tree(
    snapshot: &Snapshot,
    blob_directory: &Path,
    target: &Path,
    expected_digest: Option<&str>,
) -> Result<ApplyReport, SnapshotError> {
    validate_snapshot(snapshot)?;
    let before = inspect_tree(target)?;
    if let Some(expected) = expected_digest {
        if before.root_digest != expected {
            return Err(SnapshotError::WorkspaceConflict {
                expected: expected.to_owned(),
                actual: before.root_digest,
            });
        }
    }

    let current: BTreeMap<&str, &SnapshotEntry> = before
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let removed_paths = remove_obsolete_paths(snapshot, &before, target)?;
    let mut directories = ensure_snapshot_directories(snapshot, target)?;
    let written_paths = write_snapshot_files(snapshot, &current, blob_directory, target)?;
    sync_snapshot_directories(&directories, target)?;
    apply_directory_modes(&mut directories, target)?;

    let after = inspect_tree(target)?;
    if after.root_digest != snapshot.root_digest {
        return Err(SnapshotError::Integrity(format!(
            "reconciled workspace digest {} does not match snapshot {}",
            after.root_digest, snapshot.root_digest
        )));
    }
    Ok(ApplyReport {
        target: target.to_path_buf(),
        from_digest: before.root_digest,
        to_digest: after.root_digest,
        removed_paths,
        written_paths,
    })
}

fn remove_obsolete_paths(
    snapshot: &Snapshot,
    current: &TreeInspection,
    target: &Path,
) -> Result<u64, SnapshotError> {
    let desired: BTreeMap<&str, &SnapshotEntry> = snapshot
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut removals: Vec<&SnapshotEntry> = current
        .entries
        .iter()
        .filter(|entry| {
            desired
                .get(entry.path.as_str())
                .is_none_or(|wanted| !same_entry_type(&entry.kind, &wanted.kind))
        })
        .collect();
    removals.sort_by(|left, right| {
        path_depth(&right.path)
            .cmp(&path_depth(&left.path))
            .then_with(|| right.path.cmp(&left.path))
    });
    let count = u64::try_from(removals.len()).unwrap_or(u64::MAX);
    for entry in removals {
        remove_entry(&target.join(&entry.path))?;
    }
    Ok(count)
}

fn ensure_snapshot_directories<'a>(
    snapshot: &'a Snapshot,
    target: &Path,
) -> Result<Vec<&'a SnapshotEntry>, SnapshotError> {
    let mut directories: Vec<&SnapshotEntry> = snapshot
        .entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::Directory))
        .collect();
    directories.sort_by_key(|entry| path_depth(&entry.path));
    for directory in &directories {
        let path = target.join(&directory.path);
        ensure_real_parents(target, &path)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                remove_entry(&path)?;
                fs::create_dir(&path).map_err(|source| io_error(&path, source))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&path).map_err(|source| io_error(&path, source))?;
            }
            Err(source) => return Err(io_error(&path, source)),
        }
        set_mode(&path, 0o700)?;
    }
    Ok(directories)
}

fn write_snapshot_files(
    snapshot: &Snapshot,
    current: &BTreeMap<&str, &SnapshotEntry>,
    blob_directory: &Path,
    target: &Path,
) -> Result<u64, SnapshotError> {
    let mut written = 0_u64;
    for entry in snapshot
        .entries
        .iter()
        .filter(|entry| !matches!(entry.kind, EntryKind::Directory))
    {
        if current
            .get(entry.path.as_str())
            .is_some_and(|existing| *existing == entry)
        {
            continue;
        }
        let path = target.join(&entry.path);
        ensure_real_parents(target, &path)?;
        match &entry.kind {
            EntryKind::File { blob_sha256 } => {
                write_file_atomically(
                    &blob_directory.join(blob_sha256),
                    &path,
                    entry.mode,
                    blob_sha256,
                    entry.size,
                )?;
            }
            EntryKind::Symlink {
                target: link_target,
            } => write_symlink_atomically(Path::new(link_target), &path)?,
            EntryKind::Directory => unreachable!(),
        }
        written += 1;
    }
    Ok(written)
}

fn apply_directory_modes(
    directories: &mut Vec<&SnapshotEntry>,
    target: &Path,
) -> Result<(), SnapshotError> {
    // Directory modes are applied last so read-only directories do not block
    // creation of their children.
    directories.sort_by_key(|entry| std::cmp::Reverse(path_depth(&entry.path)));
    for directory in directories {
        let path = target.join(&directory.path);
        let handle = File::open(&path).map_err(|source| io_error(&path, source))?;
        set_mode(&path, directory.mode)?;
        handle
            .sync_all()
            .map_err(|source| io_error(&path, source))?;
    }
    Ok(())
}

fn sync_snapshot_directories(
    directories: &[&SnapshotEntry],
    target: &Path,
) -> Result<(), SnapshotError> {
    let mut paths: Vec<PathBuf> = directories
        .iter()
        .map(|entry| target.join(&entry.path))
        .collect();
    paths.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in paths {
        sync_directory(&path)?;
    }
    sync_directory(target)
}

pub(crate) fn validate_snapshot(snapshot: &Snapshot) -> Result<(), SnapshotError> {
    if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(SnapshotError::Integrity(format!(
            "unsupported snapshot schema version {}",
            snapshot.schema_version
        )));
    }
    if snapshot.label.trim().is_empty() {
        return Err(SnapshotError::Integrity(
            "snapshot label must not be empty".into(),
        ));
    }
    validate_entries(&snapshot.entries)?;
    if summarize(&snapshot.entries) != snapshot.summary {
        return Err(SnapshotError::Integrity(
            "snapshot summary does not match its entries".into(),
        ));
    }
    let digest = tree_digest(&snapshot.entries)?;
    if digest != snapshot.root_digest {
        return Err(SnapshotError::Integrity(
            "snapshot root digest does not match its entries".into(),
        ));
    }
    Ok(())
}

fn validate_entries(entries: &[SnapshotEntry]) -> Result<(), SnapshotError> {
    let mut previous: Option<&str> = None;
    let paths: std::collections::BTreeSet<&str> =
        entries.iter().map(|entry| entry.path.as_str()).collect();
    if paths.len() != entries.len() {
        return Err(SnapshotError::Integrity(
            "snapshot paths must be unique".into(),
        ));
    }
    for entry in entries {
        validate_relative_string(&entry.path)?;
        if previous.is_some_and(|path| path >= entry.path.as_str()) {
            return Err(SnapshotError::Integrity(
                "snapshot entries must be sorted by path".into(),
            ));
        }
        previous = Some(&entry.path);
        if entry.mode & !0o7777 != 0 {
            return Err(SnapshotError::Integrity(format!(
                "snapshot path {:?} has invalid permission bits",
                entry.path
            )));
        }
        match &entry.kind {
            EntryKind::Directory if entry.size != 0 => {
                return Err(SnapshotError::Integrity(format!(
                    "directory {:?} has a nonzero size",
                    entry.path
                )));
            }
            EntryKind::File { blob_sha256 } if !valid_sha256(blob_sha256) => {
                return Err(SnapshotError::Integrity(format!(
                    "file {:?} has an invalid blob digest",
                    entry.path
                )));
            }
            EntryKind::Symlink { target } if target.contains('\0') => {
                return Err(SnapshotError::Integrity(format!(
                    "symlink {:?} contains a NUL target",
                    entry.path
                )));
            }
            EntryKind::Symlink { target }
                if entry.size != u64::try_from(target.len()).unwrap_or(u64::MAX) =>
            {
                return Err(SnapshotError::Integrity(format!(
                    "symlink {:?} size does not match its target",
                    entry.path
                )));
            }
            _ => {}
        }
        let mut parent = Path::new(&entry.path).parent();
        while let Some(candidate) = parent {
            if candidate.as_os_str().is_empty() {
                break;
            }
            let parent_string = candidate.to_str().ok_or_else(|| {
                SnapshotError::Integrity("snapshot parent path is not UTF-8".into())
            })?;
            if let Some(parent_entry) = entries.iter().find(|item| item.path == parent_string) {
                if !matches!(parent_entry.kind, EntryKind::Directory) {
                    return Err(SnapshotError::Integrity(format!(
                        "snapshot path {:?} is below a non-directory",
                        entry.path
                    )));
                }
            } else {
                return Err(SnapshotError::Integrity(format!(
                    "snapshot path {:?} is missing parent {:?}",
                    entry.path, parent_string
                )));
            }
            parent = candidate.parent();
        }
    }
    Ok(())
}

fn validate_relative_string(path: &str) -> Result<(), SnapshotError> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        return Err(SnapshotError::Integrity(format!(
            "invalid normalized snapshot path {path:?}"
        )));
    }
    let parsed = Path::new(path);
    if parsed.is_absolute()
        || parsed
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(SnapshotError::Integrity(format!(
            "snapshot path {path:?} is not a normalized relative path"
        )));
    }
    Ok(())
}

fn normalized_relative(path: &Path) -> Result<String, SnapshotError> {
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(SnapshotError::Integrity(format!(
            "path {} is not normalized and relative",
            path.display()
        )));
    }
    let encoded = path
        .to_str()
        .ok_or_else(|| SnapshotError::Integrity(format!("path {} is not UTF-8", path.display())))?;
    Ok(encoded.replace(std::path::MAIN_SEPARATOR, "/"))
}

fn summarize(entries: &[SnapshotEntry]) -> SnapshotSummary {
    let mut summary = SnapshotSummary {
        entries: u64::try_from(entries.len()).unwrap_or(u64::MAX),
        ..SnapshotSummary::default()
    };
    for entry in entries {
        match entry.kind {
            EntryKind::Directory => summary.directories += 1,
            EntryKind::File { .. } => {
                summary.files += 1;
                summary.file_bytes = summary.file_bytes.saturating_add(entry.size);
            }
            EntryKind::Symlink { .. } => summary.symlinks += 1,
        }
    }
    summary
}

fn tree_digest(entries: &[SnapshotEntry]) -> Result<String, SnapshotError> {
    Ok(hex_encode(&Sha256::digest(serde_json::to_vec(entries)?)))
}

fn hash_file(path: &Path) -> Result<(String, u64), SnapshotError> {
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    if !metadata.is_file() {
        return Err(SnapshotError::Integrity(format!(
            "captured file {} changed type while reading",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| io_error(path, source))?;
        if read == 0 {
            break;
        }
        observed = observed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        hasher.update(&buffer[..read]);
    }
    if observed != metadata.len() {
        return Err(SnapshotError::Integrity(format!(
            "captured file {} changed size while reading",
            path.display()
        )));
    }
    Ok((hex_encode(&hasher.finalize()), observed))
}

fn write_file_atomically(
    source: &Path,
    destination: &Path,
    mode: u32,
    expected_digest: &str,
    expected_size: u64,
) -> Result<(), SnapshotError> {
    let mut source_options = OpenOptions::new();
    source_options.read(true);
    configure_no_follow(&mut source_options);
    let mut source_file = source_options
        .open(source)
        .map_err(|error| io_error(source, error))?;
    if !source_file
        .metadata()
        .map_err(|error| io_error(source, error))?
        .is_file()
    {
        return Err(SnapshotError::Integrity(format!(
            "snapshot blob {} is not a regular file",
            source.display()
        )));
    }
    let parent = destination.parent().ok_or_else(|| {
        SnapshotError::Integrity(format!("path {} has no parent", destination.display()))
    })?;
    let temporary = parent.join(format!(".aghv-write-{}", Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        configure_secure_create(&mut options);
        let mut output = options
            .open(&temporary)
            .map_err(|error| io_error(&temporary, error))?;
        let mut hasher = Sha256::new();
        let mut copied = 0_u64;
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = source_file
                .read(&mut buffer)
                .map_err(|error| io_error(source, error))?;
            if read == 0 {
                break;
            }
            output
                .write_all(&buffer[..read])
                .map_err(|error| io_error(&temporary, error))?;
            hasher.update(&buffer[..read]);
            copied = copied.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        }
        if copied != expected_size || hex_encode(&hasher.finalize()) != expected_digest {
            return Err(SnapshotError::Integrity(format!(
                "snapshot blob {} changed while materializing",
                source.display()
            )));
        }
        set_mode(&temporary, mode)?;
        output
            .sync_all()
            .map_err(|error| io_error(&temporary, error))?;
        fs::rename(&temporary, destination).map_err(|error| io_error(destination, error))?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ignored = fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn write_symlink_atomically(target: &Path, destination: &Path) -> Result<(), SnapshotError> {
    use std::os::unix::fs::symlink;

    let parent = destination.parent().ok_or_else(|| {
        SnapshotError::Integrity(format!("path {} has no parent", destination.display()))
    })?;
    let temporary = parent.join(format!(".aghv-link-{}", Uuid::new_v4()));
    symlink(target, &temporary).map_err(|error| io_error(&temporary, error))?;
    let result = fs::rename(&temporary, destination)
        .map_err(|error| io_error(destination, error))
        .and_then(|()| sync_directory(parent));
    if result.is_err() {
        let _ignored = fs::remove_file(&temporary);
    }
    result
}

#[cfg(not(unix))]
fn write_symlink_atomically(_target: &Path, destination: &Path) -> Result<(), SnapshotError> {
    Err(SnapshotError::UnsupportedEntry {
        path: destination.to_path_buf(),
        kind: "symlinks are not supported on this platform".into(),
    })
}

fn ensure_real_parents(root: &Path, destination: &Path) -> Result<(), SnapshotError> {
    let relative = destination.strip_prefix(root).map_err(|_| {
        SnapshotError::Integrity(format!(
            "destination {} escaped root {}",
            destination.display(),
            root.display()
        ))
    })?;
    let mut current = root.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let Component::Normal(component) = component else {
                return Err(SnapshotError::Integrity(
                    "destination parent is not normalized".into(),
                ));
            };
            current.push(component);
            let metadata =
                fs::symlink_metadata(&current).map_err(|source| io_error(&current, source))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(SnapshotError::Integrity(format!(
                    "destination parent {} is not a real directory",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

fn remove_entry(path: &Path) -> Result<(), SnapshotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir(path).map_err(|source| io_error(path, source))
        }
        Ok(_) => fs::remove_file(path).map_err(|source| io_error(path, source)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error(path, source)),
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

fn path_depth(path: &str) -> usize {
    path.bytes().filter(|byte| *byte == b'/').count()
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
fn permission_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn permission_mode(metadata: &fs::Metadata) -> u32 {
    if metadata.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), SnapshotError> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|source| io_error(path, source))
}

#[cfg(not(unix))]
fn set_mode(path: &Path, mode: u32) -> Result<(), SnapshotError> {
    let mut permissions = fs::metadata(path)
        .map_err(|source| io_error(path, source))?
        .permissions();
    permissions.set_readonly(mode & 0o222 == 0);
    fs::set_permissions(path, permissions).map_err(|source| io_error(path, source))
}

#[cfg(unix)]
fn configure_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn configure_secure_create(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_secure_create(_options: &mut OpenOptions) {}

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
    use std::fs;

    use aghv_core::TaskId;

    use super::*;
    use crate::{FileSnapshotStore, SnapshotId};

    fn temporary_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-snapshot-fs-{}-{name}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    #[test]
    fn inspection_does_not_follow_symlinks() {
        let root = temporary_root("symlink");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("file"), b"hello").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();
        let tree = inspect_tree(&root).unwrap();
        assert_eq!(tree.summary.files, 1);
        #[cfg(unix)]
        assert_eq!(tree.summary.symlinks, 1);
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn reconcile_is_idempotent_and_checks_the_base_digest() {
        let root = temporary_root("reconcile");
        let source = root.join("source");
        let target = root.join("target");
        fs::create_dir_all(source.join("dir")).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("dir/file"), b"hello").unwrap();
        let store = FileSnapshotStore::open(root.join("store")).unwrap();
        let snapshot = store.capture(TaskId::new(), "source", &source).unwrap();
        let empty = inspect_tree(&target).unwrap().root_digest;
        reconcile_tree(&snapshot, store.blob_directory(), &target, Some(&empty)).unwrap();
        assert_eq!(
            inspect_tree(&target).unwrap().root_digest,
            snapshot.root_digest
        );
        assert!(matches!(
            reconcile_tree(&snapshot, store.blob_directory(), &target, Some(&empty)),
            Err(SnapshotError::WorkspaceConflict { .. })
        ));
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn materialization_revalidates_blob_contents_while_copying() {
        let root = temporary_root("materialize-tamper");
        let source = root.join("source");
        let target = root.join("target");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file"), b"trusted").unwrap();
        let store = FileSnapshotStore::open(root.join("store")).unwrap();
        let snapshot = store.capture(TaskId::new(), "source", &source).unwrap();
        let EntryKind::File { blob_sha256 } = &snapshot.entries[0].kind else {
            panic!("expected a file entry");
        };
        fs::write(store.blob_directory().join(blob_sha256), b"changed").unwrap();
        assert!(matches!(
            materialize_snapshot(&snapshot, store.blob_directory(), &target),
            Err(SnapshotError::Integrity(message))
                if message.contains("changed while materializing")
        ));
        assert!(!target.join("file").exists());
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn unsupported_special_files_fail_closed() {
        let _unused = SnapshotId::new();
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt as _;

            let root = temporary_root("fifo");
            fs::create_dir_all(&root).unwrap();
            let fifo = root.join("fifo");
            let encoded = CString::new(fifo.as_os_str().as_bytes()).unwrap();
            // SAFETY: encoded is a valid path and the mode creates a FIFO only in the temp root.
            assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
            assert!(matches!(
                inspect_tree(&root),
                Err(SnapshotError::UnsupportedEntry { .. })
            ));
            let _ignored = fs::remove_dir_all(root);
        }
    }
}
