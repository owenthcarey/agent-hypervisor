//! Admission decisions produced by the policy engine.

use aghv_core::Capability;
use serde::{Deserialize, Serialize};

/// Why the engine reached its decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionReason {
    /// Every requested capability was covered by an allow rule.
    AllCapabilitiesAllowed,
    /// A specific capability triggered the decision.
    CapabilityMatched {
        capability: Capability,
        rule: String,
    },
    /// No rule matched, so the default action applied.
    DefaultAction,
}

/// The engine's verdict for a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Decision {
    /// Run without human involvement.
    Allow { reason: DecisionReason },
    /// Pause the task until an approval gate resolves it.
    RequireApproval { reason: DecisionReason },
    /// Refuse to run the task.
    Deny { reason: DecisionReason },
}

/// Stable, serialization-friendly verdict without its explanation payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    RequireApproval,
    Deny,
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }

    pub fn verdict(&self) -> Verdict {
        match self {
            Self::Allow { .. } => Verdict::Allow,
            Self::RequireApproval { .. } => Verdict::RequireApproval,
            Self::Deny { .. } => Verdict::Deny,
        }
    }

    pub fn reason(&self) -> &DecisionReason {
        match self {
            Self::Allow { reason } | Self::RequireApproval { reason } | Self::Deny { reason } => {
                reason
            }
        }
    }
}
