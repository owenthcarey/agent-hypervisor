//! Human approval gates for escalated tasks.

use aghv_core::TaskSpec;
use serde::{Deserialize, Serialize};

/// The resolution of an approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved { approver: String },
    Rejected { approver: String, reason: String },
}

/// A gate that resolves escalated tasks.
///
/// Real deployments will implement this over a UI, chat integration, or CI
/// approval step; the built-in implementations are for tests and headless
/// defaults.
pub trait ApprovalGate: Send + Sync {
    fn request(&self, spec: &TaskSpec) -> ApprovalOutcome;
}

/// Approves everything. Intended for tests and trusted local development.
#[derive(Debug, Clone, Copy, Default)]
pub struct AutoApprove;

impl ApprovalGate for AutoApprove {
    fn request(&self, _spec: &TaskSpec) -> ApprovalOutcome {
        ApprovalOutcome::Approved {
            approver: "auto".into(),
        }
    }
}

/// Rejects everything. The safe default for unattended environments.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

impl ApprovalGate for DenyAll {
    fn request(&self, _spec: &TaskSpec) -> ApprovalOutcome {
        ApprovalOutcome::Rejected {
            approver: "deny-all".into(),
            reason: "no interactive approver configured".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_approve_approves() {
        let spec = TaskSpec::new("t", vec!["true".into()]);
        assert!(matches!(
            AutoApprove.request(&spec),
            ApprovalOutcome::Approved { .. }
        ));
    }

    #[test]
    fn deny_all_rejects() {
        let spec = TaskSpec::new("t", vec!["true".into()]);
        assert!(matches!(
            DenyAll.request(&spec),
            ApprovalOutcome::Rejected { .. }
        ));
    }
}
