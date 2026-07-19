//! Policy engine for Agent Hypervisor.
//!
//! Given a [`aghv_core::TaskSpec`], the [`engine::PolicyEngine`] decides
//! whether the task is allowed to run, must be escalated to a human approval
//! gate, or is denied outright.

pub mod approval;
pub mod decision;
pub mod engine;

pub use approval::{ApprovalGate, ApprovalOutcome, AutoApprove, DenyAll};
pub use decision::{Decision, DecisionReason};
pub use engine::{Policy, PolicyEngine, Rule, RuleAction};
