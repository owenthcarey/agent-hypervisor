//! `ahv check`: dry-run policy evaluation for a task.

use aghv_policy::PolicyEngine;
use anyhow::Result;
use clap::Args;

use super::{default_policy, TaskArgs};

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[command(flatten)]
    pub task: TaskArgs,
}

pub fn check(args: &CheckArgs) -> Result<()> {
    let spec = args.task.to_spec()?;
    let engine = PolicyEngine::new(default_policy());
    let decision = engine.evaluate(&spec);
    println!("{}", serde_json::to_string_pretty(&decision)?);
    Ok(())
}
