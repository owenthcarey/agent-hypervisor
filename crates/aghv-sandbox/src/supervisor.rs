use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aghv_executor::ExecutionPlan;
use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::{
    ExecutionControl, ExecutionDirective, ExecutionReport, SandboxError, TerminationReason,
};

pub(crate) fn supervise(
    mut command: Command,
    plan: &ExecutionPlan,
    backend: &str,
    control: &dyn ExecutionControl,
) -> Result<ExecutionReport, SandboxError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_process_group(&mut command);

    let started_at = Utc::now();
    let start = Instant::now();
    let wall_limit = plan
        .spec()
        .limits
        .wall_time
        .unwrap_or(Duration::from_secs(300));
    let mut child = command.spawn().map_err(SandboxError::Spawn)?;
    let process_group = child.id();
    if let Err(error) = control.started(process_group) {
        kill_process_group(&mut child)?;
        return Err(SandboxError::Control(error));
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Setup("child stdout pipe was not created".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Setup("child stderr pipe was not created".into()))?;
    let budget = Arc::new(Mutex::new(OutputBudget::new(
        plan.spec().limits.output_bytes,
    )));
    let stdout_reader = spawn_reader(stdout, Arc::clone(&budget));
    let stderr_reader = spawn_reader(stderr, Arc::clone(&budget));

    let mut control_error = None;
    let termination = loop {
        if let Some(status) = child.try_wait()? {
            terminate_remaining_process_group(process_group)?;
            break status_reason(status);
        }
        match control.checkpoint() {
            Ok(ExecutionDirective::Continue) => {}
            Ok(ExecutionDirective::Cancel) => {
                kill_process_group(&mut child)?;
                break TerminationReason::Cancelled;
            }
            Err(error) => {
                kill_process_group(&mut child)?;
                control_error = Some(error);
                break TerminationReason::Cancelled;
            }
        }
        if start.elapsed() >= wall_limit {
            kill_process_group(&mut child)?;
            break TerminationReason::WallTimeExceeded;
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let stdout = stdout_reader
        .join()
        .map_err(|_| SandboxError::OutputReaderPanicked)??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| SandboxError::OutputReaderPanicked)??;
    let output_truncated = budget
        .lock()
        .map_err(|_| SandboxError::Setup("output budget lock was poisoned".into()))?
        .truncated;

    if let Some(error) = control_error {
        return Err(SandboxError::Control(error));
    }

    Ok(ExecutionReport {
        task_id: plan.spec().id,
        backend: backend.to_owned(),
        termination,
        stdout: stdout.captured,
        stderr: stderr.captured,
        stdout_bytes: stdout.observed,
        stderr_bytes: stderr.observed,
        stdout_sha256: stdout.sha256,
        stderr_sha256: stderr.sha256,
        output_truncated,
        workspace_snapshot: None,
        started_at,
        finished_at: Utc::now(),
    })
}

struct OutputBudget {
    remaining: u64,
    truncated: bool,
}

impl OutputBudget {
    fn new(limit: Option<u64>) -> Self {
        Self {
            remaining: limit.unwrap_or(8 << 20),
            truncated: false,
        }
    }

    fn take(&mut self, requested: usize) -> usize {
        let requested_u64 = u64::try_from(requested).unwrap_or(u64::MAX);
        let allowed_u64 = requested_u64.min(self.remaining);
        self.remaining -= allowed_u64;
        let allowed = usize::try_from(allowed_u64).unwrap_or(requested);
        if allowed < requested {
            self.truncated = true;
        }
        allowed
    }
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    budget: Arc<Mutex<OutputBudget>>,
) -> std::thread::JoinHandle<Result<StreamCapture, std::io::Error>> {
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut observed = 0_u64;
        let mut hasher = Sha256::new();
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            let read = reader.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            observed = observed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            hasher.update(&chunk[..read]);
            let allowed = budget
                .lock()
                .map_err(|_| std::io::Error::other("output budget lock was poisoned"))?
                .take(read);
            captured.extend_from_slice(&chunk[..allowed]);
        }
        Ok(StreamCapture {
            captured,
            observed,
            sha256: hex_encode(&hasher.finalize()),
        })
    })
}

struct StreamCapture {
    captured: Vec<u8>,
    observed: u64,
    sha256: String,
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
fn configure_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    // SAFETY: setsid is async-signal-safe and does not access Rust-managed state.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {}

#[cfg(unix)]
fn kill_process_group(child: &mut std::process::Child) -> Result<(), std::io::Error> {
    let pid = i32::try_from(child.id()).unwrap_or(i32::MAX);
    // SAFETY: kill receives a valid negative process-group identifier.
    let result = unsafe { libc::kill(-pid, libc::SIGKILL) };
    if result == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    let _status = child.wait()?;
    Ok(())
}

#[cfg(unix)]
fn terminate_remaining_process_group(process_group: u32) -> Result<(), std::io::Error> {
    let process_group = i32::try_from(process_group).unwrap_or(i32::MAX);
    // SAFETY: the child was placed in a new session whose process group is its PID.
    let result = unsafe { libc::kill(-process_group, libc::SIGKILL) };
    if result == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn kill_process_group(child: &mut std::process::Child) -> Result<(), std::io::Error> {
    child.kill()?;
    let _status = child.wait()?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn terminate_remaining_process_group(_process_group: u32) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn status_reason(status: std::process::ExitStatus) -> TerminationReason {
    use std::os::unix::process::ExitStatusExt;

    status.code().map_or_else(
        || TerminationReason::Signal(status.signal().unwrap_or_default()),
        TerminationReason::Exit,
    )
}

#[cfg(not(unix))]
fn status_reason(status: std::process::ExitStatus) -> TerminationReason {
    TerminationReason::Exit(status.code().unwrap_or(-1))
}
