//! Local subprocess backend.
//!
//! This is the reference backend used for development and tests. It runs the
//! task command as a child process with a scrubbed environment and enforces
//! the wall-clock limit. OS-level capability confinement (seccomp/Landlock on
//! Linux, sandbox-exec on macOS) is planned but not yet implemented, so this
//! backend must only be used with trusted commands.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Instant;

use aghv_core::TaskSpec;
use chrono::Utc;

use crate::{ExecutionReport, Sandbox, SandboxError};

/// Runs tasks as local child processes.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalProcessSandbox;

impl LocalProcessSandbox {
    pub fn new() -> Self {
        Self
    }
}

impl Sandbox for LocalProcessSandbox {
    fn backend_name(&self) -> &'static str {
        "local-process"
    }

    fn execute(&self, spec: &TaskSpec) -> Result<ExecutionReport, SandboxError> {
        let (program, args) = spec
            .command
            .split_first()
            .ok_or(SandboxError::EmptyCommand)?;

        tracing::info!(task = %spec.id, %program, "executing task in local sandbox");

        let started_at = Utc::now();
        let start = Instant::now();

        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(SandboxError::Spawn)?;

        let mut limit_exceeded = false;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if let Some(wall) = spec.limits.wall_time {
                if start.elapsed() > wall {
                    tracing::warn!(task = %spec.id, "wall-time limit exceeded, killing task");
                    child.kill()?;
                    child.wait()?;
                    limit_exceeded = true;
                    break None;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };

        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut out) = child.stdout.take() {
            out.read_to_string(&mut stdout)?;
        }
        if let Some(mut err) = child.stderr.take() {
            err.read_to_string(&mut stderr)?;
        }

        Ok(ExecutionReport {
            task_id: spec.id,
            exit_code: status.and_then(|s| s.code()),
            stdout,
            stderr,
            started_at,
            finished_at: Utc::now(),
            limit_exceeded,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use aghv_core::ResourceLimits;

    use super::*;

    #[test]
    fn runs_simple_command() {
        let spec = TaskSpec::new("echo", vec!["echo".into(), "hello".into()]);
        let report = LocalProcessSandbox::new().execute(&spec).unwrap();
        assert!(report.succeeded());
        assert_eq!(report.stdout.trim(), "hello");
    }

    #[test]
    fn reports_nonzero_exit() {
        let spec = TaskSpec::new("false", vec!["false".into()]);
        let report = LocalProcessSandbox::new().execute(&spec).unwrap();
        assert_eq!(report.exit_code, Some(1));
        assert!(!report.succeeded());
    }

    #[test]
    fn empty_command_is_rejected() {
        let spec = TaskSpec::new("empty", vec![]);
        assert!(matches!(
            LocalProcessSandbox::new().execute(&spec),
            Err(SandboxError::EmptyCommand)
        ));
    }

    #[test]
    fn enforces_wall_time_limit() {
        let limits = ResourceLimits {
            wall_time: Some(Duration::from_millis(100)),
            ..ResourceLimits::backend_default()
        };
        let spec = TaskSpec::new("sleep", vec!["sleep".into(), "5".into()]).with_limits(limits);
        let report = LocalProcessSandbox::new().execute(&spec).unwrap();
        assert!(report.limit_exceeded);
        assert!(!report.succeeded());
    }
}
