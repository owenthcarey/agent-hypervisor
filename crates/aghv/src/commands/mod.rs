pub mod check;
pub mod run;

use aghv_core::{Capability, CapabilitySet, TaskSpec};
use aghv_policy::{Policy, Rule, RuleAction};
use anyhow::{bail, Result};
use clap::Args;

/// Task-definition flags shared by `run` and `check`.
#[derive(Debug, Args)]
pub struct TaskArgs {
    /// Human-readable description of the task's intent.
    #[arg(long, default_value = "ad-hoc task")]
    pub description: String,

    /// Capability grants, e.g. `fs.read:/workspace/*` or `net.connect:*.github.com`.
    /// May be repeated.
    #[arg(long = "grant", value_name = "KIND:PATTERN")]
    pub grants: Vec<String>,

    /// The command to run inside the sandbox.
    #[arg(required = true, trailing_var_arg = true)]
    pub command: Vec<String>,
}

impl TaskArgs {
    pub fn to_spec(&self) -> Result<TaskSpec> {
        let capabilities: CapabilitySet = self
            .grants
            .iter()
            .map(|g| parse_capability(g))
            .collect::<Result<_>>()?;
        Ok(
            TaskSpec::new(self.description.clone(), self.command.clone())
                .with_capabilities(capabilities),
        )
    }
}

fn parse_capability(raw: &str) -> Result<Capability> {
    let Some((kind, value)) = raw.split_once(':') else {
        bail!("invalid grant {raw:?}: expected KIND:PATTERN, e.g. fs.read:/workspace/*");
    };
    let value = value.to_owned();
    Ok(match kind {
        "fs.read" => Capability::FsRead(value),
        "fs.write" => Capability::FsWrite(value),
        "net.connect" => Capability::NetConnect(value),
        "proc.spawn" => Capability::ProcSpawn(value),
        "credential.read" => Capability::CredentialRead(value),
        "service.invoke" => Capability::ServiceInvoke(value),
        other => bail!(
            "unknown capability kind {other:?} (expected one of: fs.read, fs.write, \
             net.connect, proc.spawn, credential.read, service.invoke)"
        ),
    })
}

/// The built-in development policy used until policy files are implemented:
/// workspace file access runs freely, network access requires approval, and
/// everything else is denied.
pub fn default_policy() -> Policy {
    Policy::deny_by_default("builtin-dev")
        .with_rule(Rule::new(
            "allow-workspace-read",
            Capability::FsRead("/workspace/*".into()),
            RuleAction::Allow,
        ))
        .with_rule(Rule::new(
            "allow-workspace-write",
            Capability::FsWrite("/workspace/*".into()),
            RuleAction::Allow,
        ))
        .with_rule(Rule::new(
            "gate-network",
            Capability::NetConnect("*".into()),
            RuleAction::RequireApproval,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_capability_kinds() {
        assert_eq!(
            parse_capability("fs.read:/workspace/*").unwrap(),
            Capability::FsRead("/workspace/*".into())
        );
        assert_eq!(
            parse_capability("net.connect:*.github.com").unwrap(),
            Capability::NetConnect("*.github.com".into())
        );
    }

    #[test]
    fn rejects_malformed_grants() {
        assert!(parse_capability("fs.read").is_err());
        assert!(parse_capability("bogus:/x").is_err());
    }
}
