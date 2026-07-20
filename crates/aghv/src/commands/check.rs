use aghv_executor::PreparedAdmission;
use anyhow::Result;
use clap::Args;
use serde_json::json;

use super::TaskArgs;

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[command(flatten)]
    pub task: TaskArgs,
}

pub fn check(args: &CheckArgs) -> Result<()> {
    let prepared = PreparedAdmission::prepare(
        args.task.to_spec()?,
        args.task.load_policy()?,
        args.task.workspace(),
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "task_id": prepared.task().id,
            "task_digest": prepared.task_digest(),
            "policy": prepared.policy().name,
            "policy_digest": prepared.policy_digest(),
            "request_digest": prepared.request_digest(),
            "evaluation": prepared.evaluation(),
        }))?
    );
    Ok(())
}
