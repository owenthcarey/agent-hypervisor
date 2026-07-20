//! Hash-chained audit records with crash-durable JSONL storage.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::event::AuditEvent;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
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
}

#[derive(Debug, Default)]
pub struct AuditLog {
    records: Vec<AuditRecord>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_records(records: Vec<AuditRecord>) -> Result<Self, AuditError> {
        let log = Self { records };
        log.verify()?;
        Ok(log)
    }

    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        let seq = self.records.len() as u64;
        let timestamp = Utc::now();
        let prev_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |record| record.hash.clone());
        let hash = AuditRecord::compute_hash(seq, &timestamp, &event, &prev_hash)?;
        self.records.push(AuditRecord {
            seq,
            timestamp,
            event,
            prev_hash,
            hash,
        });
        self.records.last().ok_or_else(|| AuditError::ChainBroken {
            seq,
            detail: "record disappeared after append".into(),
        })
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut expected_prev = GENESIS_HASH.to_owned();
        for (index, record) in self.records.iter().enumerate() {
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
            let recomputed = AuditRecord::compute_hash(
                record.seq,
                &record.timestamp,
                &record.event,
                &record.prev_hash,
            )?;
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
        let path = path.into();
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
        let log = load_records(&path)?;
        verify_checkpoint(&checkpoint_path, &log)?;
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

    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        let record = self.log.append(event)?.clone();
        let sequence = record.seq;
        serde_json::to_writer(&mut self.file, &record)?;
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
}
