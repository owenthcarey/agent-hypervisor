//! Rule evaluation over a task's requested capabilities.

use aghv_core::{Capability, TaskSpec};
use serde::{Deserialize, Serialize};

use crate::decision::{Decision, DecisionReason};

/// Per-capability trace used by explain, audit, and execution-plan compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEvaluation {
    pub capability: Capability,
    pub action: RuleAction,
    pub reason: DecisionReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub decision: Decision,
    pub capabilities: Vec<CapabilityEvaluation>,
}

/// What to do when a rule matches a requested capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    RequireApproval,
    Deny,
}

/// A named rule matching capabilities via the same glob semantics as
/// [`Capability::covers`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub capability: Capability,
    pub action: RuleAction,
}

impl Rule {
    pub fn new(name: impl Into<String>, capability: Capability, action: RuleAction) -> Self {
        Self {
            name: name.into(),
            capability,
            action,
        }
    }
}

/// An ordered rule set with a default action for unmatched capabilities.
///
/// Rules are evaluated first-match-wins per requested capability. The most
/// severe outcome across all requested capabilities wins overall
/// (deny > require-approval > allow).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    pub name: String,
    pub rules: Vec<Rule>,
    pub default_action: RuleAction,
}

impl Policy {
    /// A policy that denies every capability not explicitly matched.
    pub fn deny_by_default(name: impl Into<String>) -> Self {
        Self {
            version: default_policy_version(),
            name: name.into(),
            rules: Vec::new(),
            default_action: RuleAction::Deny,
        }
    }

    pub fn with_rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        use std::collections::BTreeSet;

        if self.version != 1 {
            return Err(format!("unsupported policy version {}", self.version));
        }
        if self.name.trim().is_empty() {
            return Err("policy name must not be empty".into());
        }
        let mut names = BTreeSet::new();
        for rule in &self.rules {
            if rule.name.trim().is_empty() {
                return Err("rule names must not be empty".into());
            }
            if !names.insert(&rule.name) {
                return Err(format!("duplicate rule name {:?}", rule.name));
            }
            rule.capability
                .validate()
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}

const fn default_policy_version() -> u32 {
    1
}

/// Evaluates policies against task specs.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    policy: Policy,
}

impl PolicyEngine {
    pub fn new(policy: Policy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Decide whether `spec` may run.
    pub fn evaluate(&self, spec: &TaskSpec) -> Decision {
        self.evaluate_detailed(spec).decision
    }

    /// Evaluate a task and retain the decision made for every request.
    pub fn evaluate_detailed(&self, spec: &TaskSpec) -> PolicyEvaluation {
        let mut worst: Option<(RuleAction, DecisionReason)> = None;
        let mut capabilities = Vec::with_capacity(spec.capabilities.len());

        for requested in spec.capabilities.iter() {
            let (action, reason) = self.evaluate_capability(requested);
            capabilities.push(CapabilityEvaluation {
                capability: requested.clone(),
                action,
                reason: reason.clone(),
            });
            let severity = action_severity(action);
            if worst
                .as_ref()
                .is_none_or(|(current, _)| severity > action_severity(*current))
            {
                worst = Some((action, reason));
            }
        }

        let (action, reason) =
            worst.unwrap_or((RuleAction::Allow, DecisionReason::AllCapabilitiesAllowed));

        tracing::debug!(task = %spec.id, ?action, "policy decision");

        let decision = match action {
            RuleAction::Allow => Decision::Allow { reason },
            RuleAction::RequireApproval => Decision::RequireApproval { reason },
            RuleAction::Deny => Decision::Deny { reason },
        };
        PolicyEvaluation {
            decision,
            capabilities,
        }
    }

    fn evaluate_capability(&self, requested: &Capability) -> (RuleAction, DecisionReason) {
        for rule in &self.policy.rules {
            if rule.capability.covers(requested) {
                return (
                    rule.action,
                    DecisionReason::CapabilityMatched {
                        capability: requested.clone(),
                        rule: rule.name.clone(),
                    },
                );
            }
        }
        (self.policy.default_action, DecisionReason::DefaultAction)
    }
}

fn action_severity(action: RuleAction) -> u8 {
    match action {
        RuleAction::Allow => 0,
        RuleAction::RequireApproval => 1,
        RuleAction::Deny => 2,
    }
}

#[cfg(test)]
mod tests {
    use aghv_core::CapabilitySet;

    use super::*;

    fn spec_with(caps: impl IntoIterator<Item = Capability>) -> TaskSpec {
        TaskSpec::new("test", vec!["true".into()])
            .with_capabilities(caps.into_iter().collect::<CapabilitySet>())
    }

    fn workspace_policy() -> Policy {
        Policy::deny_by_default("workspace")
            .with_rule(Rule::new(
                "allow-workspace-read",
                Capability::FsRead("/workspace/*".into()),
                RuleAction::Allow,
            ))
            .with_rule(Rule::new(
                "gate-network",
                Capability::NetConnect("*".into()),
                RuleAction::RequireApproval,
            ))
    }

    #[test]
    fn empty_capability_set_is_allowed() {
        let engine = PolicyEngine::new(workspace_policy());
        assert!(engine.evaluate(&spec_with([])).is_allow());
    }

    #[test]
    fn allowed_capability_passes() {
        let engine = PolicyEngine::new(workspace_policy());
        let spec = spec_with([Capability::FsRead("/workspace/src/main.rs".into())]);
        assert!(engine.evaluate(&spec).is_allow());
    }

    #[test]
    fn unmatched_capability_hits_default_deny() {
        let engine = PolicyEngine::new(workspace_policy());
        let spec = spec_with([Capability::FsWrite("/etc/passwd".into())]);
        assert!(engine.evaluate(&spec).is_deny());
    }

    #[test]
    fn most_severe_outcome_wins() {
        let engine = PolicyEngine::new(workspace_policy());
        let spec = spec_with([
            Capability::FsRead("/workspace/a".into()),
            Capability::NetConnect("api.github.com".into()),
            Capability::CredentialRead("aws".into()),
        ]);
        assert!(engine.evaluate(&spec).is_deny());
    }

    #[test]
    fn approval_gate_outcome() {
        let engine = PolicyEngine::new(workspace_policy());
        let spec = spec_with([Capability::NetConnect("api.github.com".into())]);
        assert!(matches!(
            engine.evaluate(&spec),
            Decision::RequireApproval { .. }
        ));
    }

    #[test]
    fn detailed_evaluation_records_every_capability() {
        let evaluation = PolicyEngine::new(workspace_policy()).evaluate_detailed(&spec_with([
            Capability::FsRead("/workspace/a".into()),
            Capability::NetConnect("api.github.com".into()),
        ]));
        assert_eq!(evaluation.capabilities.len(), 2);
    }
}
