use aghv_executor::PreparedAdmission;
use aghv_policy::Decision;
use aghv_sandbox::{LinuxSandbox, Sandbox, UnsafeLocalProcessSandbox};
use anyhow::{bail, Result};
use clap::Args;
use serde_json::json;

use super::run::BackendChoice;
use super::TaskArgs;

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[command(flatten)]
    pub task: TaskArgs,

    #[arg(long, value_enum, default_value_t = BackendChoice::Secure)]
    pub backend: BackendChoice,

    /// Required when checking the explicitly unsafe backend.
    #[arg(long)]
    pub allow_unsafe: bool,
}

pub fn check(args: &CheckArgs) -> Result<()> {
    if matches!(args.backend, BackendChoice::UnsafeLocal) && !args.allow_unsafe {
        bail!("--backend unsafe-local also requires --allow-unsafe");
    }
    let prepared = PreparedAdmission::prepare_with_requirements(
        args.task.to_spec()?,
        args.task.load_policy()?,
        args.task.workspace(),
        args.backend.requirements(),
    )?;
    let backend: Box<dyn Sandbox> = match args.backend {
        BackendChoice::Secure => Box::new(LinuxSandbox::new(std::env::current_exe()?)),
        BackendChoice::UnsafeLocal => Box::new(UnsafeLocalProcessSandbox::acknowledged()),
    };
    let backend_support = match &prepared.evaluation().decision {
        Decision::Deny { .. } => None,
        Decision::Allow { .. }
            if matches!(
                prepared.requirements().backend,
                aghv_executor::BackendClass::UnsafeLocal
            ) =>
        {
            let approval = prepared.approve("preflight-only");
            Some(backend.support(&prepared.clone().admit(Some(approval))?))
        }
        Decision::Allow { .. } => Some(backend.support(&prepared.clone().admit(None)?)),
        Decision::RequireApproval { .. } => {
            let approval = prepared.approve("preflight-only");
            Some(backend.support(&prepared.clone().admit(Some(approval))?))
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "task_id": prepared.task().id,
            "task_digest": prepared.task_digest(),
            "policy": prepared.policy().name,
            "policy_digest": prepared.policy_digest(),
            "request_digest": prepared.request_digest(),
            "evaluation": prepared.evaluation(),
            "execution_requirements": prepared.requirements(),
            "backend_support": backend_support,
        }))?
    );
    Ok(())
}
