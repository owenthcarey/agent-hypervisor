//! Explicitly unsafe compatibility backend.

use std::process::Command;

use aghv_executor::{BackendClass, ExecutionPlan, MinimumSecurity};

use crate::supervisor::supervise;
use crate::{
    BackendSupport, ExecutionControl, ExecutionReport, Sandbox, SandboxError, SecurityLevel,
};

#[derive(Debug, Clone, Copy)]
pub struct UnsafeLocalProcessSandbox {
    acknowledged: bool,
}

impl UnsafeLocalProcessSandbox {
    /// Construct the backend only after an operator explicitly acknowledges it.
    pub fn acknowledged() -> Self {
        Self { acknowledged: true }
    }
}

impl Sandbox for UnsafeLocalProcessSandbox {
    fn backend_name(&self) -> &'static str {
        "unsafe-local-process"
    }

    fn support(&self, plan: &ExecutionPlan) -> BackendSupport {
        let mut plan_rejections = Vec::new();
        if plan.requirements().backend != BackendClass::UnsafeLocal
            || plan.requirements().minimum_security != MinimumSecurity::ExplicitlyUnsafe
        {
            plan_rejections
                .push("execution plan is not bound to the explicitly unsafe backend class".into());
        }
        BackendSupport {
            backend: self.backend_name().into(),
            security_level: SecurityLevel::Unsafe,
            available: self.acknowledged,
            unsupported_capabilities: Vec::new(),
            unsupported_limits: Vec::new(),
            plan_rejections,
            notes: vec![
                "capabilities and OS resource limits are not enforced".into(),
                "use only with trusted commands".into(),
            ],
        }
    }

    fn execute_controlled(
        &self,
        plan: &ExecutionPlan,
        control: &dyn ExecutionControl,
    ) -> Result<ExecutionReport, SandboxError> {
        if !self.acknowledged {
            return Err(SandboxError::Unsupported(
                "unsafe backend was not explicitly acknowledged".into(),
            ));
        }
        let (program, arguments) = plan
            .spec()
            .command
            .split_first()
            .ok_or_else(|| SandboxError::Setup("empty command".into()))?;
        let mut command = Command::new(program);
        command
            .args(arguments)
            .current_dir(plan.workspace())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default());
        supervise(command, plan, self.backend_name(), control)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use aghv_core::{ResourceLimits, TaskSpec};
    use aghv_executor::{ExecutionRequirements, PreparedAdmission};
    use aghv_policy::Policy;

    use super::*;
    use crate::TerminationReason;

    fn plan(command: Vec<String>, limits: ResourceLimits) -> aghv_executor::ExecutionPlan {
        let prepared = PreparedAdmission::prepare_with_requirements(
            TaskSpec::new("supervisor test", command).with_limits(limits),
            Policy::deny_by_default("test"),
            &std::env::temp_dir(),
            ExecutionRequirements::unsafe_local(),
        )
        .unwrap();
        let approval = prepared.approve("unsafe-test");
        prepared.admit(Some(approval)).unwrap()
    }

    #[test]
    fn drains_large_output_without_deadlocking() {
        let limits = ResourceLimits {
            output_bytes: Some(300_000),
            wall_time: Some(Duration::from_secs(5)),
            ..ResourceLimits::backend_default()
        };
        let plan = plan(
            vec![
                "head".into(),
                "-c".into(),
                "200000".into(),
                "/dev/zero".into(),
            ],
            limits,
        );
        let report = UnsafeLocalProcessSandbox::acknowledged()
            .execute(&plan)
            .unwrap();
        assert!(report.succeeded());
        assert_eq!(report.stdout.len(), 200_000);
        assert_eq!(report.stdout_bytes, 200_000);
        assert_eq!(report.stdout_sha256.len(), 64);
        assert!(!report.output_truncated);
    }

    #[test]
    fn caps_output_while_continuing_to_drain() {
        let limits = ResourceLimits {
            output_bytes: Some(1_024),
            wall_time: Some(Duration::from_secs(5)),
            ..ResourceLimits::backend_default()
        };
        let plan = plan(
            vec![
                "head".into(),
                "-c".into(),
                "200000".into(),
                "/dev/zero".into(),
            ],
            limits,
        );
        let report = UnsafeLocalProcessSandbox::acknowledged()
            .execute(&plan)
            .unwrap();
        assert_eq!(report.stdout.len() + report.stderr.len(), 1_024);
        assert_eq!(report.stdout_bytes, 200_000);
        assert!(report.output_truncated);
    }

    #[test]
    fn wall_timeout_terminates_the_process_group() {
        let limits = ResourceLimits {
            wall_time: Some(Duration::from_millis(100)),
            output_bytes: Some(1_024),
            ..ResourceLimits::backend_default()
        };
        let plan = plan(
            vec!["sh".into(), "-c".into(), "sleep 5 & wait".into()],
            limits,
        );
        let report = UnsafeLocalProcessSandbox::acknowledged()
            .execute(&plan)
            .unwrap();
        assert_eq!(report.termination, TerminationReason::WallTimeExceeded);
    }

    #[test]
    fn direct_child_exit_terminates_background_descendants() {
        let limits = ResourceLimits {
            wall_time: Some(Duration::from_secs(1)),
            output_bytes: Some(1_024),
            ..ResourceLimits::backend_default()
        };
        let plan = plan(vec!["sh".into(), "-c".into(), "sleep 5 &".into()], limits);
        let started = std::time::Instant::now();
        let report = UnsafeLocalProcessSandbox::acknowledged()
            .execute(&plan)
            .unwrap();
        assert!(report.succeeded());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
