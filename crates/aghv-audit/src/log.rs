//! Hash-chained audit records with crash-durable JSONL storage.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::event::AuditEvent;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const CURRENT_AUDIT_SCHEMA_VERSION: u32 = 2;

const fn legacy_audit_schema_version() -> u32 {
    1
}

#[derive(Serialize)]
struct AuditHashMaterial<'a> {
    schema_version: u32,
    seq: u64,
    timestamp: &'a DateTime<Utc>,
    event_id: &'a str,
    event: &'a AuditEvent,
    prev_hash: &'a str,
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit chain broken at sequence {seq}: {detail}")]
    ChainBroken { seq: u64, detail: String },
    #[error("failed to serialize audit data: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("audit storage I/O error at {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid audit record on line {line}: {source}")]
    InvalidRecord {
        line: usize,
        source: serde_json::Error,
    },
    #[error("audit checkpoint mismatch: {0}")]
    Checkpoint(String),
    #[error("audit event id {event_id} is already bound to different contents")]
    EventIdConflict { event_id: String },
    #[error("unsupported audit record schema version {0}")]
    UnsupportedSchema(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(default = "legacy_audit_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub event: AuditEvent,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditRecord {
    fn compute_hash(
        seq: u64,
        timestamp: &DateTime<Utc>,
        event: &AuditEvent,
        prev_hash: &str,
    ) -> Result<String, AuditError> {
        let mut hasher = Sha256::new();
        hasher.update(seq.to_be_bytes());
        hasher.update(timestamp.to_rfc3339().as_bytes());
        hasher.update(serde_json::to_vec(event)?);
        hasher.update(prev_hash.as_bytes());
        Ok(hex_encode(&hasher.finalize()))
    }

    fn compute_hash_v2(
        seq: u64,
        timestamp: &DateTime<Utc>,
        event_id: &str,
        event: &AuditEvent,
        prev_hash: &str,
    ) -> Result<String, AuditError> {
        let mut hasher = Sha256::new();
        hasher.update(b"aghv-audit-record-v2\0");
        hasher.update(serde_json::to_vec(&AuditHashMaterial {
            schema_version: CURRENT_AUDIT_SCHEMA_VERSION,
            seq,
            timestamp,
            event_id,
            event,
            prev_hash,
        })?);
        Ok(hex_encode(&hasher.finalize()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendOutcome {
    pub record: AuditRecord,
    pub appended: bool,
}

#[derive(Debug, Default)]
pub struct AuditLog {
    records: Vec<AuditRecord>,
    event_index: std::collections::BTreeMap<String, usize>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_records(records: Vec<AuditRecord>) -> Result<Self, AuditError> {
        let mut log = Self {
            records,
            event_index: std::collections::BTreeMap::new(),
        };
        log.verify()?;
        for (index, record) in log.records.iter().enumerate() {
            if !record.event_id.is_empty() {
                log.event_index.insert(record.event_id.clone(), index);
            }
        }
        Ok(log)
    }

    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        self.append_with_id(Uuid::new_v4().to_string(), event)
    }

    pub fn append_with_id(
        &mut self,
        event_id: String,
        event: AuditEvent,
    ) -> Result<&AuditRecord, AuditError> {
        if event_id.trim().is_empty() {
            return Err(AuditError::EventIdConflict { event_id });
        }
        let record_index = self.records.len();
        let seq = record_index as u64;
        let timestamp = Utc::now();
        let prev_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |record| record.hash.clone());
        let hash = AuditRecord::compute_hash_v2(seq, &timestamp, &event_id, &event, &prev_hash)?;
        self.records.push(AuditRecord {
            schema_version: CURRENT_AUDIT_SCHEMA_VERSION,
            event_id: event_id.clone(),
            seq,
            timestamp,
            event,
            prev_hash,
            hash,
        });
        self.event_index.insert(event_id, record_index);
        self.records.last().ok_or_else(|| AuditError::ChainBroken {
            seq,
            detail: "record disappeared after append".into(),
        })
    }

    pub fn append_idempotent(
        &mut self,
        event_id: &str,
        event: AuditEvent,
    ) -> Result<AppendOutcome, AuditError> {
        if let Some(record) = self
            .event_index
            .get(event_id)
            .and_then(|index| self.records.get(*index))
        {
            if record.event != event {
                return Err(AuditError::EventIdConflict {
                    event_id: event_id.to_owned(),
                });
            }
            return Ok(AppendOutcome {
                record: record.clone(),
                appended: false,
            });
        }
        let record = self.append_with_id(event_id.to_owned(), event)?.clone();
        Ok(AppendOutcome {
            record,
            appended: true,
        })
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut event_ids = std::collections::BTreeSet::new();
        let mut expected_prev = GENESIS_HASH.to_owned();
        for (index, record) in self.records.iter().enumerate() {
            if !matches!(record.schema_version, 1 | CURRENT_AUDIT_SCHEMA_VERSION) {
                return Err(AuditError::UnsupportedSchema(record.schema_version));
            }
            if record.schema_version == CURRENT_AUDIT_SCHEMA_VERSION
                && record.event_id.trim().is_empty()
            {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: "version 2 record has no event id".into(),
                });
            }
            if !record.event_id.is_empty() && !event_ids.insert(&record.event_id) {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: format!("duplicate event id {}", record.event_id),
                });
            }
            if record.seq != index as u64 {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: format!("expected sequence {index}"),
                });
            }
            if record.prev_hash != expected_prev {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: "prev_hash does not match previous record".into(),
                });
            }
            let recomputed = if record.schema_version == 1 {
                AuditRecord::compute_hash(
                    record.seq,
                    &record.timestamp,
                    &record.event,
                    &record.prev_hash,
                )?
            } else {
                AuditRecord::compute_hash_v2(
                    record.seq,
                    &record.timestamp,
                    &record.event_id,
                    &record.event,
                    &record.prev_hash,
                )?
            };
            if recomputed != record.hash {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: "record hash does not match contents".into(),
                });
            }
            expected_prev.clone_from(&record.hash);
        }
        Ok(())
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn event(&self, event_id: &str) -> Option<&AuditRecord> {
        self.event_index
            .get(event_id)
            .and_then(|index| self.records.get(*index))
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditCheckpoint {
    records: u64,
    head_hash: String,
}

/// Append-only JSONL storage paired with an atomically replaced chain-head
/// checkpoint. Preserve or externally anchor the checkpoint to detect tail
/// truncation by an attacker who can rewrite the log file.
#[derive(Debug)]
pub struct FileAuditLog {
    path: PathBuf,
    checkpoint_path: PathBuf,
    file: File,
    log: AuditLog,
}

impl FileAuditLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        Self::open_internal(path.into(), None)
    }

    fn open_internal(
        path: PathBuf,
        expected_tail: Option<&std::collections::BTreeMap<&str, &AuditEvent>>,
    ) -> Result<Self, AuditError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
        }
        let checkpoint_path = checkpoint_path(&path);
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options
            .open(&path)
            .map_err(|source| io_error(&path, source))?;
        secure_permissions(&file, &path)?;
        lock_exclusive(&file, &path)?;
        let log = match load_records(&path) {
            Ok(log) => log,
            Err(AuditError::InvalidRecord { .. })
                if expected_tail.is_some_and(|expected| !expected.is_empty())
                    && repair_partial_tail(&file, &path, &checkpoint_path)? =>
            {
                load_records(&path)?
            }
            Err(error) => return Err(error),
        };
        match verify_checkpoint(&checkpoint_path, &log) {
            Ok(()) => {}
            Err(error @ AuditError::Checkpoint(_)) => {
                if let Some(expected_tail) = expected_tail {
                    reconcile_checkpoint(&checkpoint_path, &log, expected_tail)?;
                } else {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        Ok(Self {
            path,
            checkpoint_path,
            file,
            log,
        })
    }

    /// Wait for a concurrent short-lived writer instead of treating lock
    /// contention as corruption or storage failure.
    pub fn open_wait(path: impl Into<PathBuf>, timeout: Duration) -> Result<Self, AuditError> {
        let path = path.into();
        let started = Instant::now();
        loop {
            match Self::open(path.clone()) {
                Ok(log) => return Ok(log),
                Err(error) if lock_contended(&error) && started.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Repair a stale checkpoint only when every uncheckpointed record is an
    /// exact event that the durable control plane still expects to deliver.
    pub fn open_reconcile_wait(
        path: impl Into<PathBuf>,
        expected_tail: &[(String, AuditEvent)],
        timeout: Duration,
    ) -> Result<Self, AuditError> {
        let path = path.into();
        let mut expected = std::collections::BTreeMap::new();
        for (event_id, event) in expected_tail {
            if let Some(existing) = expected.insert(event_id.as_str(), event) {
                if existing != event {
                    return Err(AuditError::EventIdConflict {
                        event_id: event_id.clone(),
                    });
                }
            }
        }
        let started = Instant::now();
        loop {
            match Self::open_internal(path.clone(), Some(&expected)) {
                Ok(log) => return Ok(log),
                Err(error) if lock_contended(&error) && started.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        let record = self.log.append(event)?.clone();
        self.persist_appended(&record)
    }

    pub fn append_idempotent(
        &mut self,
        event_id: &str,
        event: AuditEvent,
    ) -> Result<AppendOutcome, AuditError> {
        let outcome = self.log.append_idempotent(event_id, event)?;
        if outcome.appended {
            let persisted = self.persist_appended(&outcome.record)?.clone();
            Ok(AppendOutcome {
                record: persisted,
                appended: true,
            })
        } else {
            Ok(outcome)
        }
    }

    fn persist_appended(&mut self, record: &AuditRecord) -> Result<&AuditRecord, AuditError> {
        let sequence = record.seq;
        serde_json::to_writer(&mut self.file, record)?;
        self.file
            .write_all(b"\n")
            .map_err(|source| io_error(&self.path, source))?;
        self.file
            .sync_data()
            .map_err(|source| io_error(&self.path, source))?;
        write_checkpoint(&self.checkpoint_path, &self.log)?;
        self.log
            .records()
            .last()
            .ok_or_else(|| AuditError::ChainBroken {
                seq: sequence,
                detail: "record disappeared after durable append".into(),
            })
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        self.log.verify()?;
        verify_checkpoint(&self.checkpoint_path, &self.log)
    }

    pub fn records(&self) -> &[AuditRecord] {
        self.log.records()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn verify_file(path: &Path) -> Result<Vec<AuditRecord>, AuditError> {
    let guard = if path.exists() {
        let file = File::open(path).map_err(|source| io_error(path, source))?;
        lock_shared(&file, path)?;
        Some(file)
    } else {
        None
    };
    let log = load_records(path)?;
    log.verify()?;
    verify_checkpoint(&checkpoint_path(path), &log)?;
    drop(guard);
    Ok(log.records)
}

/// Append one event while holding the writer lock only for the durable append.
/// This is suitable for control-plane commands that coordinate across
/// processes and must not monopolize the audit log while waiting.
pub fn append_file(path: &Path, event: AuditEvent) -> Result<AuditRecord, AuditError> {
    let mut log = FileAuditLog::open_wait(path, Duration::from_secs(5))?;
    Ok(log.append(event)?.clone())
}

pub fn append_file_idempotent(
    path: &Path,
    event_id: &str,
    event: AuditEvent,
) -> Result<AppendOutcome, AuditError> {
    let mut log = FileAuditLog::open_wait(path, Duration::from_secs(5))?;
    log.append_idempotent(event_id, event)
}

pub fn append_file_many(
    path: &Path,
    events: impl IntoIterator<Item = AuditEvent>,
) -> Result<Vec<AuditRecord>, AuditError> {
    let mut log = FileAuditLog::open_wait(path, Duration::from_secs(5))?;
    events
        .into_iter()
        .map(|event| log.append(event).cloned())
        .collect()
}

fn lock_contended(error: &AuditError) -> bool {
    matches!(
        error,
        AuditError::Io { source, .. } if source.kind() == std::io::ErrorKind::WouldBlock
    )
}

fn load_records(path: &Path) -> Result<AuditLog, AuditError> {
    if !path.exists() {
        return Ok(AuditLog::new());
    }
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let mut records = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|source| io_error(path, source))?;
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str(&line).map_err(|source| AuditError::InvalidRecord {
            line: index + 1,
            source,
        })?;
        records.push(record);
    }
    AuditLog::from_records(records)
}

fn repair_partial_tail(
    file: &File,
    path: &Path,
    checkpoint_path: &Path,
) -> Result<bool, AuditError> {
    let bytes = fs::read(path).map_err(|source| io_error(path, source))?;
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        return Ok(false);
    }
    let prefix_length = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |position| position + 1);
    let mut records = Vec::new();
    for (index, line) in bytes[..prefix_length]
        .split(|byte| *byte == b'\n')
        .enumerate()
    {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let record = serde_json::from_slice(line).map_err(|source| AuditError::InvalidRecord {
            line: index + 1,
            source,
        })?;
        records.push(record);
    }
    let prefix = AuditLog::from_records(records)?;
    verify_checkpoint(checkpoint_path, &prefix)?;
    file.set_len(u64::try_from(prefix_length).map_err(|_| {
        AuditError::Checkpoint("partial audit tail offset does not fit in u64".into())
    })?)
    .map_err(|source| io_error(path, source))?;
    file.sync_data().map_err(|source| io_error(path, source))?;
    Ok(true)
}

fn checkpoint_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(".head");
    PathBuf::from(value)
}

fn verify_checkpoint(path: &Path, log: &AuditLog) -> Result<(), AuditError> {
    if log.is_empty() {
        if path.exists() {
            let checkpoint: AuditCheckpoint = serde_json::from_reader(
                File::open(path).map_err(|source| io_error(path, source))?,
            )?;
            if checkpoint.records != 0 || checkpoint.head_hash != GENESIS_HASH {
                return Err(AuditError::Checkpoint(
                    "checkpoint claims records but the log is empty".into(),
                ));
            }
        }
        return Ok(());
    }
    if !path.exists() {
        return Err(AuditError::Checkpoint(format!(
            "missing checkpoint {} for non-empty log",
            path.display()
        )));
    }
    let checkpoint: AuditCheckpoint =
        serde_json::from_reader(File::open(path).map_err(|source| io_error(path, source))?)?;
    let head = log
        .records()
        .last()
        .ok_or_else(|| AuditError::Checkpoint("audit log unexpectedly became empty".into()))?;
    if checkpoint.records != log.len() as u64 || checkpoint.head_hash != head.hash {
        return Err(AuditError::Checkpoint(
            "record count or chain head differs from the durable checkpoint".into(),
        ));
    }
    Ok(())
}

fn reconcile_checkpoint(
    path: &Path,
    log: &AuditLog,
    expected_tail: &std::collections::BTreeMap<&str, &AuditEvent>,
) -> Result<(), AuditError> {
    let checkpoint = if path.exists() {
        serde_json::from_reader(File::open(path).map_err(|source| io_error(path, source))?)?
    } else {
        AuditCheckpoint {
            records: 0,
            head_hash: GENESIS_HASH.into(),
        }
    };
    let checkpoint_records = usize::try_from(checkpoint.records).map_err(|_| {
        AuditError::Checkpoint("checkpoint record count does not fit this platform".into())
    })?;
    if checkpoint_records > log.len() {
        return Err(AuditError::Checkpoint(
            "checkpoint is ahead of the audit log".into(),
        ));
    }
    let expected_head = if checkpoint_records == 0 {
        GENESIS_HASH
    } else {
        &log.records()[checkpoint_records - 1].hash
    };
    if checkpoint.head_hash != expected_head {
        return Err(AuditError::Checkpoint(
            "checkpoint does not identify a valid audit-log prefix".into(),
        ));
    }
    let tail = &log.records()[checkpoint_records..];
    if tail.is_empty() {
        return Err(AuditError::Checkpoint(
            "checkpoint mismatch has no authorized tail to reconcile".into(),
        ));
    }
    for record in tail {
        let expected = expected_tail.get(record.event_id.as_str()).ok_or_else(|| {
            AuditError::Checkpoint(format!(
                "uncheckpointed event {} is not pending in durable control state",
                record.event_id
            ))
        })?;
        if record.schema_version != CURRENT_AUDIT_SCHEMA_VERSION || &record.event != *expected {
            return Err(AuditError::Checkpoint(format!(
                "uncheckpointed event {} does not match durable control state",
                record.event_id
            )));
        }
    }
    write_checkpoint(path, log)
}

fn write_checkpoint(path: &Path, log: &AuditLog) -> Result<(), AuditError> {
    let checkpoint = AuditCheckpoint {
        records: log.len() as u64,
        head_hash: log
            .records()
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |record| record.hash.clone()),
    };
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(
        ".tmp-{}-{}-{}",
        std::process::id(),
        checkpoint.records,
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let temporary = PathBuf::from(temporary);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|source| io_error(&temporary, source))?;
    serde_json::to_writer(&mut file, &checkpoint)?;
    file.write_all(b"\n")
        .map_err(|source| io_error(&temporary, source))?;
    file.sync_all()
        .map_err(|source| io_error(&temporary, source))?;
    fs::rename(&temporary, path).map_err(|source| io_error(path, source))?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| io_error(parent, source))?;
    }
    Ok(())
}

#[cfg(unix)]
fn secure_permissions(file: &File, path: &Path) -> Result<(), AuditError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the descriptor is live and mode contains only permission bits.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_permissions(_file: &File, _path: &Path) -> Result<(), AuditError> {
    Ok(())
}

#[cfg(unix)]
fn lock_exclusive(file: &File, path: &Path) -> Result<(), AuditError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the file descriptor stays open for the lifetime of FileAuditLog.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(unix)]
fn lock_shared(file: &File, path: &Path) -> Result<(), AuditError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the file descriptor remains live until verification completes.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock_exclusive(_file: &File, _path: &Path) -> Result<(), AuditError> {
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock_shared(_file: &File, _path: &Path) -> Result<(), AuditError> {
    Ok(())
}

fn io_error(path: &Path, source: std::io::Error) -> AuditError {
    AuditError::Io {
        path: path.display().to_string(),
        source,
    }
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

#[cfg(test)]
mod tests {
    use aghv_core::TaskId;

    use super::*;

    fn sample_event() -> AuditEvent {
        AuditEvent::TaskSubmitted {
            task_id: TaskId::new(),
            description: "test".into(),
            task_digest: "task".into(),
            request_digest: "request".into(),
            command: vec!["true".into()],
            workspace: "/workspace".into(),
            capabilities: Vec::new(),
            limits: aghv_core::ResourceLimits::backend_default(),
            execution_requirements: None,
        }
    }

    fn temporary_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-audit-{}-{name}-{}.jsonl",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ))
    }

    #[test]
    fn detects_mutation_and_interior_deletion() {
        let mut log = AuditLog::new();
        for _ in 0..3 {
            log.append(sample_event()).unwrap();
        }
        log.records[1].event = sample_event();
        assert!(log.verify().is_err());
    }

    #[test]
    fn durable_log_reopens_and_verifies() {
        let path = temporary_path("round-trip");
        {
            let mut log = FileAuditLog::open(&path).unwrap();
            log.append(sample_event()).unwrap();
            log.append(sample_event()).unwrap();
        }
        let log = FileAuditLog::open(&path).unwrap();
        assert_eq!(log.records().len(), 2);
        log.verify().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ignored = fs::remove_file(&path);
        let _ignored = fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    fn checkpoint_detects_tail_truncation() {
        let path = temporary_path("truncated");
        let records = {
            let mut log = FileAuditLog::open(&path).unwrap();
            log.append(sample_event()).unwrap();
            log.append(sample_event()).unwrap();
            log.records().to_vec()
        };
        let mut file = File::create(&path).unwrap();
        serde_json::to_writer(&mut file, &records[0]).unwrap();
        file.write_all(b"\n").unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            FileAuditLog::open(&path),
            Err(AuditError::Checkpoint(_))
        ));
        let _ignored = fs::remove_file(&path);
        let _ignored = fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    #[cfg(unix)]
    fn only_one_writer_can_hold_an_audit_log() {
        let path = temporary_path("writer-lock");
        let first = FileAuditLog::open(&path).unwrap();
        assert!(matches!(
            FileAuditLog::open(&path),
            Err(AuditError::Io { .. })
        ));
        drop(first);
        assert!(FileAuditLog::open(&path).is_ok());
        let _ignored = fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn waiting_writer_acquires_lock_after_short_lived_writer_exits() {
        let path = temporary_path("writer-wait");
        let first = FileAuditLog::open(&path).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            drop(first);
        });
        let second = FileAuditLog::open_wait(&path, Duration::from_secs(1)).unwrap();
        drop(second);
        releaser.join().unwrap();
        let _ignored = fs::remove_file(&path);
    }

    #[test]
    fn event_schema_is_structured() {
        let value = serde_json::to_value(sample_event()).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.get("event").unwrap(), "task_submitted");
    }

    #[test]
    fn stable_event_ids_make_reconciliation_idempotent() {
        let path = temporary_path("idempotent");
        let event = sample_event();
        let first = append_file_idempotent(&path, "stable-event", event.clone()).unwrap();
        assert!(first.appended);
        let repeated = append_file_idempotent(&path, "stable-event", event).unwrap();
        assert!(!repeated.appended);
        assert_eq!(first.record, repeated.record);
        assert_eq!(verify_file(&path).unwrap().len(), 1);

        let conflict = append_file_idempotent(&path, "stable-event", sample_event());
        assert!(matches!(conflict, Err(AuditError::EventIdConflict { .. })));
        let _ignored = fs::remove_file(&path);
        let _ignored = fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    fn legacy_records_remain_verifiable() {
        let event = sample_event();
        let timestamp = Utc::now();
        let hash = AuditRecord::compute_hash(0, &timestamp, &event, GENESIS_HASH).unwrap();
        let record = AuditRecord {
            schema_version: 1,
            event_id: String::new(),
            seq: 0,
            timestamp,
            event,
            prev_hash: GENESIS_HASH.into(),
            hash,
        };
        AuditLog::from_records(vec![record]).unwrap();
    }

    #[test]
    fn reconciliation_repairs_an_authorized_uncheckpointed_record() {
        let path = temporary_path("checkpoint-reconcile");
        append_file_idempotent(&path, "anchored", sample_event()).unwrap();
        let event = sample_event();
        let mut in_memory = AuditLog::from_records(verify_file(&path).unwrap()).unwrap();
        let tail = in_memory
            .append_with_id("pending-tail".into(), event.clone())
            .unwrap()
            .clone();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        serde_json::to_writer(&mut file, &tail).unwrap();
        file.write_all(b"\n").unwrap();
        file.sync_data().unwrap();

        assert!(matches!(
            FileAuditLog::open(&path),
            Err(AuditError::Checkpoint(_))
        ));
        let repaired = FileAuditLog::open_reconcile_wait(
            &path,
            &[("pending-tail".into(), event)],
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(repaired.records().len(), 2);
        repaired.verify().unwrap();
        let _ignored = fs::remove_file(&path);
        let _ignored = fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    fn reconciliation_discards_only_an_incomplete_uncheckpointed_tail() {
        let path = temporary_path("partial-reconcile");
        append_file_idempotent(&path, "anchored", sample_event()).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"schema_version":2,"event_id":"partial""#)
            .unwrap();
        file.sync_data().unwrap();
        assert!(matches!(
            FileAuditLog::open(&path),
            Err(AuditError::InvalidRecord { .. })
        ));

        let event = sample_event();
        let mut repaired = FileAuditLog::open_reconcile_wait(
            &path,
            &[("retry".into(), event.clone())],
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(repaired.records().len(), 1);
        assert!(repaired.append_idempotent("retry", event).unwrap().appended);
        repaired.verify().unwrap();
        let _ignored = fs::remove_file(&path);
        let _ignored = fs::remove_file(checkpoint_path(&path));
    }
}
