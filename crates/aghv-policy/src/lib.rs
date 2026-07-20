//! Policy engine for Agent Hypervisor.
//!
//! Given a [`aghv_core::TaskSpec`], the [`engine::PolicyEngine`] decides
//! whether the task is allowed to run, must be escalated to a human approval
//! gate, or is denied outright.

pub mod approval;
pub mod config;
pub mod decision;
pub mod engine;

pub use approval::{ApprovalGate, ApprovalOutcome, AutoApprove, DenyAll};
pub use config::PolicyLoadError;
pub use decision::{Decision, DecisionReason, Verdict};
pub use engine::{CapabilityEvaluation, Policy, PolicyEngine, PolicyEvaluation, Rule, RuleAction};
