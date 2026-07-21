pub mod audit;
pub mod check;
pub mod doctor;
pub mod policy;
pub mod run;
pub mod task;

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use aghv_core::{Capability, CapabilitySet, ResourceLimits, TaskSpec};
use aghv_policy::{Policy, Rule, RuleAction};
use anyhow::{bail, Context, Result};
use clap::Args;

#[derive(Debug, Args)]
pub struct TaskArgs {
    #[arg(long, default_value = "ad-hoc task")]
    pub description: String,

    /// Requested capability, e.g. `fs.read:/workspace/**`. May be repeated.
    #[arg(long = "grant", value_name = "KIND:PATTERN")]
    pub grants: Vec<String>,

    /// Host directory exposed inside the sandbox as `/workspace`.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,

    /// Versioned TOML policy. Uses the built-in development policy when omitted.
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,

    #[arg(long, default_value_t = 300)]
    pub wall_time_secs: u64,

    #[arg(long, default_value_t = 120)]
    pub cpu_time_secs: u64,

    #[arg(long, default_value_t = 1024)]
    pub memory_mib: u64,

    #[arg(long, default_value_t = 32)]
    pub max_processes: u32,

    #[arg(long, default_value_t = 8)]
    pub output_mib: u64,

    /// Hard total capacity of a secure transactional workspace, including its base snapshot.
    /// Direct and unsafe-local execution cannot enforce this limit.
    #[arg(long)]
    pub disk_write_mib: Option<u64>,

    #[arg(required = true, trailing_var_arg = true)]
    pub command: Vec<String>,
}

impl TaskArgs {
    pub fn to_spec(&self) -> Result<TaskSpec> {
        let capabilities: CapabilitySet = self
            .grants
            .iter()
            .map(|raw| Capability::from_str(raw).map_err(anyhow::Error::from))
            .collect::<Result<_>>()?;
        let limits = ResourceLimits {
            wall_time: Some(Duration::from_secs(self.wall_time_secs)),
            cpu_time: Some(Duration::from_secs(self.cpu_time_secs)),
            memory_bytes: Some(mib(self.memory_mib)?),
            disk_write_bytes: self.disk_write_mib.map(mib).transpose()?,
            max_processes: Some(self.max_processes),
            network_egress_bytes: None,
            output_bytes: Some(mib(self.output_mib)?),
        };
        let spec = TaskSpec::new(self.description.clone(), self.command.clone())
            .with_capabilities(capabilities)
            .with_limits(limits);
        spec.validate().map_err(anyhow::Error::from)?;
        Ok(spec)
    }

    pub fn load_policy(&self) -> Result<Policy> {
        self.policy.as_deref().map_or_else(
            || Ok(default_policy()),
            |path| Policy::load(path).with_context(|| format!("load policy {}", path.display())),
        )
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }
}

fn mib(value: u64) -> Result<u64> {
    value
        .checked_mul(1 << 20)
        .context("MiB value overflows a 64-bit byte count")
}

pub fn default_policy() -> Policy {
    Policy::deny_by_default("builtin-dev")
        .with_rule(Rule::new(
            "allow-workspace-read",
            Capability::FsRead("/workspace/**".into()),
            RuleAction::Allow,
        ))
        .with_rule(Rule::new(
            "allow-workspace-write",
            Capability::FsWrite("/workspace/**".into()),
            RuleAction::Allow,
        ))
        .with_rule(Rule::new(
            "gate-network",
            Capability::NetConnect("*".into()),
            RuleAction::RequireApproval,
        ))
}

pub fn audit_path(configured: Option<&Path>, create_parent: bool) -> Result<PathBuf> {
    let path = if let Some(path) = configured {
        path.to_owned()
    } else if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(state).join("aghv/audit.jsonl")
    } else if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        PathBuf::from(home).join(".local/state/aghv/audit.jsonl")
    } else {
        bail!("cannot choose an audit path: set HOME, USERPROFILE, or XDG_STATE_HOME");
    };
    let absolute = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute
        .parent()
        .context("audit path must have a parent directory")?;
    if create_parent {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create audit directory {}", parent.display()))?;
    } else if !parent.is_dir() {
        bail!("audit directory {} does not exist", parent.display());
    }
    let parent = std::fs::canonicalize(parent)
        .with_context(|| format!("resolve audit directory {}", parent.display()))?;
    let file_name = absolute
        .file_name()
        .context("audit path must name a file")?;
    let resolved = parent.join(file_name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(_) => std::fs::canonicalize(&resolved)
            .with_context(|| format!("resolve audit path {}", resolved.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => {
            Err(error).with_context(|| format!("inspect audit path {}", resolved.display()))
        }
    }
}

pub fn control_path(configured: Option<&Path>) -> Result<PathBuf> {
    let path = if let Some(path) = configured {
        path.to_owned()
    } else if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(state).join("aghv/control")
    } else if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        PathBuf::from(home).join(".local/state/aghv/control")
    } else {
        bail!("cannot choose a control path: set HOME, USERPROFILE, or XDG_STATE_HOME");
    };
    let absolute = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    std::fs::create_dir_all(&absolute)
        .with_context(|| format!("create control directory {}", absolute.display()))?;
    std::fs::canonicalize(&absolute)
        .with_context(|| format!("resolve control directory {}", absolute.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_policy_is_valid() {
        default_policy().validate().unwrap();
    }
}
