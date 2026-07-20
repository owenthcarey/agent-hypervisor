//! Resource limits applied to a sandboxed task.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Hard resource limits requested for an execution.
///
/// A backend must reject a task before spawning it if it cannot enforce a
/// configured limit. `None` delegates the choice to the backend profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub wall_time: Option<Duration>,
    /// Maximum CPU time for each process in the task tree.
    pub cpu_time: Option<Duration>,
    /// Maximum address space; this conservatively bounds resident memory.
    pub memory_bytes: Option<u64>,
    pub disk_write_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub network_egress_bytes: Option<u64>,
    /// Maximum captured bytes across stdout and stderr.
    pub output_bytes: Option<u64>,
}

impl ResourceLimits {
    /// Conservative defaults that current secure backends can enforce.
    pub fn strict() -> Self {
        Self {
            wall_time: Some(Duration::from_secs(300)),
            cpu_time: Some(Duration::from_secs(120)),
            memory_bytes: Some(1 << 30),
            // Total filesystem and egress quotas require dedicated brokers.
            disk_write_bytes: None,
            max_processes: Some(32),
            network_egress_bytes: None,
            output_bytes: Some(8 << 20),
        }
    }

    pub fn backend_default() -> Self {
        Self {
            wall_time: None,
            cpu_time: None,
            memory_bytes: None,
            disk_write_bytes: None,
            max_processes: None,
            network_egress_bytes: None,
            output_bytes: None,
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        let valid_duration = |name: &str, value: Option<Duration>| {
            if value.is_some_and(|duration| duration.is_zero()) {
                Err(CoreError::InvalidLimit(format!("{name} must be positive")))
            } else {
                Ok(())
            }
        };
        valid_duration("wall_time", self.wall_time)?;
        valid_duration("cpu_time", self.cpu_time)?;

        for (name, value) in [
            ("memory_bytes", self.memory_bytes),
            ("disk_write_bytes", self.disk_write_bytes),
            ("network_egress_bytes", self.network_egress_bytes),
            ("output_bytes", self.output_bytes),
        ] {
            if value == Some(0) {
                return Err(CoreError::InvalidLimit(format!("{name} must be positive")));
            }
        }
        if self.max_processes == Some(0) {
            return Err(CoreError::InvalidLimit(
                "max_processes must be positive".into(),
            ));
        }
        Ok(())
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::strict()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_strict_and_valid() {
        let limits = ResourceLimits::default();
        assert_eq!(limits, ResourceLimits::strict());
        limits.validate().unwrap();
    }

    #[test]
    fn zero_limits_are_rejected() {
        let limits = ResourceLimits {
            output_bytes: Some(0),
            ..ResourceLimits::backend_default()
        };
        assert!(limits.validate().is_err());
    }
}
