//! Resource limits applied to a sandboxed task.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Hard resource limits enforced by the sandbox backend.
///
/// `None` means "backend default", not "unlimited".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum wall-clock runtime.
    pub wall_time: Option<Duration>,
    /// Maximum CPU time across all task processes.
    pub cpu_time: Option<Duration>,
    /// Maximum resident memory in bytes.
    pub memory_bytes: Option<u64>,
    /// Maximum bytes written to disk.
    pub disk_write_bytes: Option<u64>,
    /// Maximum number of concurrently running processes.
    pub max_processes: Option<u32>,
    /// Maximum total network egress in bytes.
    pub network_egress_bytes: Option<u64>,
}

impl ResourceLimits {
    /// Conservative defaults suitable for an untrusted task.
    pub fn strict() -> Self {
        Self {
            wall_time: Some(Duration::from_secs(300)),
            cpu_time: Some(Duration::from_secs(120)),
            memory_bytes: Some(1 << 30),       // 1 GiB
            disk_write_bytes: Some(256 << 20), // 256 MiB
            max_processes: Some(32),
            network_egress_bytes: Some(64 << 20), // 64 MiB
        }
    }

    /// No limits set; the sandbox backend applies its own defaults.
    pub fn backend_default() -> Self {
        Self {
            wall_time: None,
            cpu_time: None,
            memory_bytes: None,
            disk_write_bytes: None,
            max_processes: None,
            network_egress_bytes: None,
        }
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
    fn default_is_strict() {
        assert_eq!(ResourceLimits::default(), ResourceLimits::strict());
    }

    #[test]
    fn serde_round_trip() {
        let limits = ResourceLimits::strict();
        let json = serde_json::to_string(&limits).unwrap();
        let back: ResourceLimits = serde_json::from_str(&json).unwrap();
        assert_eq!(limits, back);
    }
}
