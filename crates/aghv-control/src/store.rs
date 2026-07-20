use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aghv_core::{TaskId, TaskStatus, TerminationReason};
use aghv_executor::PreparedAdmission;
use chrono::{TimeDelta, Utc};
use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    ApprovalDecision, ApprovalEnvelope, CancellationRequest, ExecutionLease, ExecutionOutcome,
    LocalApprovalAuthority, PersistedTask, StoredRequest, TaskState, TaskSummary,
};

const REQUEST_FILE: &str = "request.json";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "lock";
const STDOUT_FILE: &str = "stdout.bin";
const STDERR_FILE: &str = "stderr.bin";

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("control-plane I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("control-plane serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("task {0} does not exist")]
    NotFound(TaskId),
    #[error("task {0} already exists")]
    AlreadyExists(TaskId),
    #[error("task {task_id} cannot transition from {from:?} to {to:?}")]
    InvalidTransition {
        task_id: TaskId,
        from: TaskStatus,
        to: TaskStatus,
    },
    #[error("task {task_id} is {actual:?}; expected {expected}")]
    InvalidState {
        task_id: TaskId,
        actual: TaskStatus,
        expected: String,
    },
    #[error("task {0} requires an authenticated approval")]
    ApprovalRequired(TaskId),
    #[error("approval for task {task_id} expired at {expires_at}")]
    ApprovalExpired {
        task_id: TaskId,
        expires_at: chrono::DateTime<Utc>,
    },
    #[error("invalid approval: {0}")]
    InvalidApproval(String),
    #[error("task {0} already has an active execution lease")]
    LeaseConflict(TaskId),
    #[error("execution lease does not match running task {0}")]
    LeaseMismatch(TaskId),
    #[error("task {task_id} still has a live executor process {holder_pid}")]
    LeaseStillActive { task_id: TaskId, holder_pid: u32 },
    #[error("task {task_id} still has a live worker process group {process_group}")]
    WorkerStillActive { task_id: TaskId, process_group: u32 },
    #[error("unsupported control-plane schema version {0}")]
    UnsupportedSchema(u32),
    #[error("control-plane integrity error: {0}")]
    Integrity(String),
    #[error("admission error: {0}")]
    Admission(String),
}

#[derive(Debug, Clone)]
pub struct ControlStore {
    root: PathBuf,
    tasks: PathBuf,
    authority: LocalApprovalAuthority,
}

impl ControlStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ControlError> {
        let requested = path.as_ref();
        fs::create_dir_all(requested).map_err(|source| io_error(requested, source))?;
        secure_directory(requested)?;
        let root = fs::canonicalize(requested).map_err(|source| io_error(requested, source))?;
        let tasks = root.join("tasks");
        if fs::symlink_metadata(&tasks).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(ControlError::Integrity(format!(
                "control tasks directory {} may not be a symlink",
                tasks.display()
            )));
        }
        fs::create_dir_all(&tasks).map_err(|source| io_error(&tasks, source))?;
        secure_directory(&tasks)?;
        let authority = LocalApprovalAuthority::open(&root)?;
        Ok(Self {
            root,
            tasks,
            authority,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn approval_authority(&self) -> &LocalApprovalAuthority {
        &self.authority
    }

    pub fn submit(&self, prepared: &PreparedAdmission) -> Result<PersistedTask, ControlError> {
        let request = StoredRequest::from_prepared(prepared);
        let state = TaskState::new(&request);
        let task = PersistedTask { request, state };
        task.verify()?;

        let final_path = self.task_dir(task.request.task.id);
        if final_path.exists() {
            return Err(ControlError::AlreadyExists(task.request.task.id));
        }
        let staging = self
            .tasks
            .join(format!(".new-{}-{}", task.request.task.id, Uuid::new_v4()));
        fs::create_dir(&staging).map_err(|source| io_error(&staging, source))?;
        secure_directory(&staging)?;
        let result = (|| {
            write_json_new(&staging.join(REQUEST_FILE), &task.request)?;
            write_json_new(&staging.join(STATE_FILE), &task.state)?;
            create_lock_file(&staging.join(LOCK_FILE))?;
            sync_directory(&staging)?;
            fs::rename(&staging, &final_path).map_err(|source| {
                if source.kind() == std::io::ErrorKind::AlreadyExists {
                    ControlError::AlreadyExists(task.request.task.id)
                } else {
                    io_error(&final_path, source)
                }
            })?;
            sync_directory(&self.tasks)
        })();
        if result.is_err() {
            let _ignored = fs::remove_dir_all(&staging);
        }
        result?;
        Ok(task)
    }

    pub fn load(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::shared(&task_dir.join(LOCK_FILE))?;
        self.load_unlocked(task_id)
    }

    pub fn list(&self) -> Result<Vec<TaskSummary>, ControlError> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.tasks).map_err(|source| io_error(&self.tasks, source))? {
            let entry = entry.map_err(|source| io_error(&self.tasks, source))?;
            if !entry
                .file_type()
                .map_err(|source| io_error(&entry.path(), source))?
                .is_dir()
            {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(id) = TaskId::from_str(name) {
                    ids.push(id);
                }
            }
        }
        ids.sort_unstable();
        ids.into_iter()
            .map(|id| self.load(id).map(|task| TaskSummary::from(&task)))
            .collect()
    }

    pub fn resolve_approval(
        &self,
        task_id: TaskId,
        decision: ApprovalDecision,
        approver: &str,
        reason: &str,
        valid_for: TimeDelta,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |request, state| {
            if state.status != TaskStatus::AwaitingApproval {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "awaiting_approval".into(),
                });
            }
            let approval = self.authority.resolve(
                task_id,
                &request.request_digest,
                decision,
                approver,
                reason,
                valid_for,
            )?;
            self.authority.verify(&approval)?;
            state.approval = Some(approval);
            match decision {
                ApprovalDecision::Approved => {
                    state.transition(TaskStatus::Ready, approver, "approval granted")?;
                }
                ApprovalDecision::Rejected => {
                    state.transition(TaskStatus::Cancelled, approver, "approval rejected")?;
                }
            }
            Ok(())
        })
    }

    pub fn acquire_execution(&self, task_id: TaskId) -> Result<ExecutionLease, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if task.state.status == TaskStatus::Running || task.state.lease.is_some() {
            return Err(ControlError::LeaseConflict(task_id));
        }
        if task.state.status != TaskStatus::Ready {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "ready".into(),
            });
        }
        if task.request.requires_approval() {
            let approval = task
                .state
                .approval
                .as_ref()
                .ok_or(ControlError::ApprovalRequired(task_id))?;
            self.verify_approval(&task.request, approval)?;
            if approval.is_expired(Utc::now()) {
                let expires_at = approval.expires_at;
                task.state.approval = None;
                task.state.transition(
                    TaskStatus::AwaitingApproval,
                    "control-plane",
                    "approval expired before execution",
                )?;
                self.save_state(&task.state)?;
                return Err(ControlError::ApprovalExpired {
                    task_id,
                    expires_at,
                });
            }
        }
        let now = Utc::now();
        let lease = ExecutionLease {
            lease_id: Uuid::new_v4().to_string(),
            holder_pid: std::process::id(),
            worker_process_group: None,
            acquired_at: now,
            heartbeat_at: now,
        };
        task.state.lease = Some(lease.clone());
        task.state
            .transition(TaskStatus::Running, "executor", "execution lease acquired")?;
        self.save_state(&task.state)?;
        Ok(lease)
    }

    pub fn record_worker_process_group(
        &self,
        task_id: TaskId,
        lease_id: &str,
        process_group: u32,
    ) -> Result<(), ControlError> {
        if process_group == 0 {
            return Err(ControlError::Integrity(
                "worker process group must not be zero".into(),
            ));
        }
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let lease = state
                .lease
                .as_mut()
                .ok_or(ControlError::LeaseMismatch(task_id))?;
            match lease.worker_process_group {
                Some(recorded) if recorded != process_group => {
                    return Err(ControlError::Integrity(format!(
                        "execution lease already records worker process group {recorded}"
                    )));
                }
                Some(_) => {}
                None => lease.worker_process_group = Some(process_group),
            }
            state.updated_at = Utc::now();
            Ok(())
        })?;
        Ok(())
    }

    /// Validate the current execution authorization without acquiring a lease.
    /// Expired approvals are durably demoted back to awaiting approval.
    pub fn ensure_ready(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        if task.state.status != TaskStatus::Ready {
            return Err(ControlError::InvalidState {
                task_id,
                actual: task.state.status,
                expected: "ready".into(),
            });
        }
        if task.request.requires_approval() {
            let approval = task
                .state
                .approval
                .as_ref()
                .ok_or(ControlError::ApprovalRequired(task_id))?;
            self.verify_approval(&task.request, approval)?;
            if approval.is_expired(Utc::now()) {
                let expires_at = approval.expires_at;
                task.state.approval = None;
                task.state.transition(
                    TaskStatus::AwaitingApproval,
                    "control-plane",
                    "approval expired before execution",
                )?;
                self.save_state(&task.state)?;
                return Err(ControlError::ApprovalExpired {
                    task_id,
                    expires_at,
                });
            }
        }
        Ok(task)
    }

    pub fn heartbeat(&self, task_id: TaskId, lease_id: &str) -> Result<(), ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let now = Utc::now();
            state
                .lease
                .as_mut()
                .ok_or(ControlError::LeaseMismatch(task_id))?
                .heartbeat_at = now;
            state.updated_at = now;
            Ok(())
        })?;
        Ok(())
    }

    pub fn request_cancellation(
        &self,
        task_id: TaskId,
        requested_by: &str,
        reason: &str,
    ) -> Result<PersistedTask, ControlError> {
        if requested_by.trim().is_empty() || reason.trim().is_empty() {
            return Err(ControlError::Integrity(
                "cancellation actor and reason must not be empty".into(),
            ));
        }
        self.update(task_id, |_request, state| {
            if state.status.is_terminal() {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "a non-terminal state".into(),
                });
            }
            state.cancellation = Some(CancellationRequest {
                requested_at: Utc::now(),
                requested_by: requested_by.trim().into(),
                reason: reason.trim().into(),
            });
            if state.status == TaskStatus::Running {
                note_state(
                    state,
                    requested_by,
                    format!("cancellation requested: {reason}"),
                );
            } else {
                state.transition(TaskStatus::Cancelled, requested_by, reason)?;
            }
            Ok(())
        })
    }

    pub fn cancellation_requested(
        &self,
        task_id: TaskId,
        lease_id: &str,
    ) -> Result<bool, ControlError> {
        let task = self.load(task_id)?;
        verify_lease(&task.state, task_id, lease_id)?;
        Ok(task.state.cancellation.is_some())
    }

    pub fn persist_artifacts(
        &self,
        task_id: TaskId,
        lease_id: &str,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<(PathBuf, PathBuf), ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let task = self.load_unlocked(task_id)?;
        verify_lease(&task.state, task_id, lease_id)?;
        let stdout_path = task_dir.join(STDOUT_FILE);
        let stderr_path = task_dir.join(STDERR_FILE);
        atomic_write(&stdout_path, stdout)?;
        atomic_write(&stderr_path, stderr)?;
        Ok((stdout_path, stderr_path))
    }

    pub fn finish_execution(
        &self,
        task_id: TaskId,
        lease_id: &str,
        outcome: ExecutionOutcome,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            let next = match outcome.termination {
                TerminationReason::Exit(0) => TaskStatus::Completed,
                TerminationReason::Cancelled => TaskStatus::Cancelled,
                _ => TaskStatus::Failed,
            };
            state.outcome = Some(outcome);
            state.lease = None;
            state.transition(next, "executor", "execution finished")?;
            Ok(())
        })
    }

    pub fn fail_execution(
        &self,
        task_id: TaskId,
        lease_id: &str,
        error: &str,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            verify_lease(state, task_id, lease_id)?;
            state.last_error = Some(error.to_owned());
            state.lease = None;
            state.transition(TaskStatus::Failed, "executor", "execution failed")?;
            Ok(())
        })
    }

    /// Resolve a lease left behind by a crashed executor. This never retries
    /// the task automatically because it may already have produced effects.
    pub fn recover_execution(
        &self,
        task_id: TaskId,
        actor: &str,
        reason: &str,
    ) -> Result<PersistedTask, ControlError> {
        self.update(task_id, |_request, state| {
            if state.status != TaskStatus::Running || state.lease.is_none() {
                return Err(ControlError::InvalidState {
                    task_id,
                    actual: state.status,
                    expected: "running with an execution lease".into(),
                });
            }
            let holder_pid = state
                .lease
                .as_ref()
                .ok_or(ControlError::LeaseMismatch(task_id))?
                .holder_pid;
            if process_is_alive(holder_pid) {
                return Err(ControlError::LeaseStillActive {
                    task_id,
                    holder_pid,
                });
            }
            if let Some(process_group) = state
                .lease
                .as_ref()
                .and_then(|lease| lease.worker_process_group)
            {
                if process_group_is_alive(process_group) {
                    return Err(ControlError::WorkerStillActive {
                        task_id,
                        process_group,
                    });
                }
            }
            state.last_error = Some(format!("recovered abandoned lease: {reason}"));
            state.lease = None;
            state.transition(TaskStatus::Failed, actor, reason)?;
            Ok(())
        })
    }

    pub fn verify_approval(
        &self,
        request: &StoredRequest,
        approval: &ApprovalEnvelope,
    ) -> Result<(), ControlError> {
        self.verify_approval_binding(request, approval)?;
        if approval.decision != ApprovalDecision::Approved {
            return Err(ControlError::InvalidApproval(
                "approval envelope does not grant execution".into(),
            ));
        }
        Ok(())
    }

    fn verify_approval_binding(
        &self,
        request: &StoredRequest,
        approval: &ApprovalEnvelope,
    ) -> Result<(), ControlError> {
        self.authority.verify(approval)?;
        if approval.task_id != request.task.id || approval.request_digest != request.request_digest
        {
            return Err(ControlError::InvalidApproval(
                "approval does not resolve this exact request".into(),
            ));
        }
        Ok(())
    }

    fn update(
        &self,
        task_id: TaskId,
        update: impl FnOnce(&StoredRequest, &mut TaskState) -> Result<(), ControlError>,
    ) -> Result<PersistedTask, ControlError> {
        let task_dir = self.require_task_dir(task_id)?;
        let _lock = TaskLock::exclusive(&task_dir.join(LOCK_FILE))?;
        let mut task = self.load_unlocked(task_id)?;
        update(&task.request, &mut task.state)?;
        task.state.verify_for(&task.request)?;
        self.save_state(&task.state)?;
        Ok(task)
    }

    fn load_unlocked(&self, task_id: TaskId) -> Result<PersistedTask, ControlError> {
        let directory = self.require_task_dir(task_id)?;
        let request = read_json(&directory.join(REQUEST_FILE))?;
        let state = read_json(&directory.join(STATE_FILE))?;
        let task = PersistedTask { request, state };
        task.verify()?;
        if let Some(approval) = &task.state.approval {
            self.verify_approval_binding(&task.request, approval)?;
        }
        Ok(task)
    }

    fn save_state(&self, state: &TaskState) -> Result<(), ControlError> {
        let directory = self.require_task_dir(state.task_id)?;
        atomic_write_json(&directory.join(STATE_FILE), state)
    }

    fn task_dir(&self, task_id: TaskId) -> PathBuf {
        self.tasks.join(task_id.to_string())
    }

    fn require_task_dir(&self, task_id: TaskId) -> Result<PathBuf, ControlError> {
        let path = self.task_dir(task_id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ControlError::Integrity(format!(
                    "task directory {} may not be a symlink",
                    path.display()
                )));
            }
            Ok(_) => {
                return Err(ControlError::Integrity(format!(
                    "task path {} is not a directory",
                    path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ControlError::NotFound(task_id));
            }
            Err(source) => return Err(io_error(&path, source)),
        }
        Ok(path)
    }
}

fn verify_lease(state: &TaskState, task_id: TaskId, lease_id: &str) -> Result<(), ControlError> {
    if state.status != TaskStatus::Running
        || state
            .lease
            .as_ref()
            .is_none_or(|lease| lease.lease_id != lease_id)
    {
        return Err(ControlError::LeaseMismatch(task_id));
    }
    Ok(())
}

fn note_state(state: &mut TaskState, actor: &str, detail: String) {
    state.revision = state.revision.saturating_add(1);
    state.updated_at = Utc::now();
    state.history.push(crate::StateTransition {
        revision: state.revision,
        at: state.updated_at,
        from: Some(state.status),
        to: state.status,
        actor: actor.into(),
        detail,
    });
}

#[cfg(unix)]
fn process_is_alive(pid: u32) -> bool {
    let pid = i32::try_from(pid).unwrap_or(i32::MAX);
    // SAFETY: signal zero checks existence and permission without sending a signal.
    let result = unsafe { libc::kill(pid, 0) };
    if result == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

#[cfg(not(unix))]
const fn process_is_alive(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
fn process_group_is_alive(process_group: u32) -> bool {
    let process_group = i32::try_from(process_group).unwrap_or(i32::MAX);
    // SAFETY: signal zero checks the process group's existence without sending a signal.
    let result = unsafe { libc::kill(-process_group, 0) };
    if result == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

#[cfg(not(unix))]
const fn process_group_is_alive(_process_group: u32) -> bool {
    // Fail closed: the portable standard library cannot establish that the
    // recorded worker and its descendants have stopped.
    true
}

#[derive(Debug)]
pub struct TaskLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: File,
}

impl TaskLock {
    fn shared(path: &Path) -> Result<Self, ControlError> {
        Self::open(path, false)
    }

    fn exclusive(path: &Path) -> Result<Self, ControlError> {
        Self::open(path, true)
    }

    fn open(path: &Path, exclusive: bool) -> Result<Self, ControlError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        configure_no_follow(&mut options);
        let file = options
            .open(path)
            .map_err(|source| io_error(path, source))?;
        lock_file(&file, path, exclusive)?;
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for TaskLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // SAFETY: the descriptor is live until this Drop implementation returns.
        let _ignored = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
fn lock_file(file: &File, path: &Path, exclusive: bool) -> Result<(), ControlError> {
    use std::os::fd::AsRawFd;

    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: the descriptor remains live in TaskLock while the lock is held.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock_file(_file: &File, _path: &Path, _exclusive: bool) -> Result<(), ControlError> {
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, ControlError> {
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_json_new(path: &Path, value: &impl Serialize) -> Result<(), ControlError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    configure_secure_open(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")
        .map_err(|source| io_error(path, source))?;
    file.sync_all().map_err(|source| io_error(path, source))?;
    secure_file(&file, path)
}

fn atomic_write_json(path: &Path, value: &impl Serialize) -> Result<(), ControlError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write(path, &bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ControlError> {
    let parent = path
        .parent()
        .ok_or_else(|| ControlError::Integrity(format!("path {} has no parent", path.display())))?;
    let temporary = parent.join(format!(
        ".{}-{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        Uuid::new_v4()
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        configure_secure_open(&mut options);
        let mut file = options
            .open(&temporary)
            .map_err(|source| io_error(&temporary, source))?;
        file.write_all(bytes)
            .map_err(|source| io_error(&temporary, source))?;
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            file.write_all(b"\n")
                .map_err(|source| io_error(&temporary, source))?;
        }
        file.sync_all()
            .map_err(|source| io_error(&temporary, source))?;
        secure_file(&file, &temporary)?;
        fs::rename(&temporary, path).map_err(|source| io_error(path, source))?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ignored = fs::remove_file(&temporary);
    }
    result
}

fn create_lock_file(path: &Path) -> Result<(), ControlError> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    configure_secure_open(&mut options);
    let file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    file.sync_all().map_err(|source| io_error(path, source))?;
    secure_file(&file, path)
}

#[cfg(unix)]
fn configure_secure_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_secure_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn configure_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn secure_file(file: &File, path: &Path) -> Result<(), ControlError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the descriptor is live and mode contains only permission bits.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_file(_file: &File, _path: &Path) -> Result<(), ControlError> {
    Ok(())
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> Result<(), ControlError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|source| io_error(path, source))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_directory(_path: &Path) -> Result<(), ControlError> {
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), ControlError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io_error(path, source))
}

fn io_error(path: &Path, source: std::io::Error) -> ControlError {
    ControlError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use aghv_core::{TaskSpec, TerminationReason};
    use aghv_executor::ExecutionRequirements;
    use aghv_policy::{Policy, Rule, RuleAction};

    use super::*;

    fn temporary_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-control-{}-{name}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    fn prepared(workspace: &Path, action: RuleAction) -> PreparedAdmission {
        let capability = "fs.read:/workspace/**".parse().unwrap();
        let policy = Policy::deny_by_default("test").with_rule(Rule::new(
            "workspace-read",
            capability,
            action,
        ));
        let task = TaskSpec::new("test", vec!["true".into()]).with_capabilities(
            ["fs.read:/workspace/file".parse().unwrap()]
                .into_iter()
                .collect(),
        );
        PreparedAdmission::prepare_with_requirements(
            task,
            policy,
            workspace,
            ExecutionRequirements::unsafe_local(),
        )
        .unwrap()
    }

    #[test]
    fn task_survives_reopen_and_exact_approval_is_required() {
        let root = temporary_root("approval");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let submitted = store
            .submit(&prepared(&workspace, RuleAction::RequireApproval))
            .unwrap();
        let id = submitted.request.task.id;
        assert_eq!(submitted.state.status, TaskStatus::AwaitingApproval);
        drop(store);

        let store = ControlStore::open(root.join("state")).unwrap();
        let approved = store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "reviewed request",
                TimeDelta::minutes(5),
            )
            .unwrap();
        assert_eq!(approved.state.status, TaskStatus::Ready);
        let lease = store.acquire_execution(id).unwrap();
        assert!(store
            .acquire_execution(id)
            .is_err_and(|error| matches!(error, ControlError::LeaseConflict(_))));
        #[cfg(unix)]
        assert!(matches!(
            store.recover_execution(id, "operator", "not actually abandoned"),
            Err(ControlError::LeaseStillActive { .. })
        ));
        let (stdout_path, stderr_path) = store
            .persist_artifacts(id, &lease.lease_id, b"ok\n", b"")
            .unwrap();
        let finished = store
            .finish_execution(
                id,
                &lease.lease_id,
                ExecutionOutcome {
                    backend: "unsafe-local-process".into(),
                    termination: TerminationReason::Exit(0),
                    exit_code: Some(0),
                    stdout_bytes: 3,
                    stderr_bytes: 0,
                    stdout_sha256: "out".into(),
                    stderr_sha256: "err".into(),
                    output_truncated: false,
                    stdout_path,
                    stderr_path,
                    started_at: Utc::now(),
                    finished_at: Utc::now(),
                },
            )
            .unwrap();
        assert_eq!(finished.state.status, TaskStatus::Completed);
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn cancellation_is_observable_by_the_lease_holder() {
        let root = temporary_root("cancel");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task = store
            .submit(&prepared(&workspace, RuleAction::Allow))
            .unwrap();
        let id = task.request.task.id;
        store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "unsafe execution reviewed",
                TimeDelta::minutes(5),
            )
            .unwrap();
        let lease = store.acquire_execution(id).unwrap();
        store
            .request_cancellation(id, "operator", "stop now")
            .unwrap();
        assert!(store.cancellation_requested(id, &lease.lease_id).unwrap());
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn expired_approval_is_durably_returned_to_waiting() {
        let root = temporary_root("expired");
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let store = ControlStore::open(root.join("state")).unwrap();
        let task = store
            .submit(&prepared(&workspace, RuleAction::RequireApproval))
            .unwrap();
        let id = task.request.task.id;
        store
            .resolve_approval(
                id,
                ApprovalDecision::Approved,
                "operator",
                "short approval",
                TimeDelta::milliseconds(1),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(matches!(
            store.ensure_ready(id),
            Err(ControlError::ApprovalExpired { .. })
        ));
        assert_eq!(
            store.load(id).unwrap().state.status,
            TaskStatus::AwaitingApproval
        );
        let _ignored = fs::remove_dir_all(root);
    }
}
