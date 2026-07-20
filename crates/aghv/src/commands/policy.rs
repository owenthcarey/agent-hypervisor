use std::path::PathBuf;

use aghv_policy::Policy;
use anyhow::Result;
use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    command: PolicyCommand,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse and validate a versioned TOML policy.
    Validate { path: PathBuf },
}

pub fn policy(args: &PolicyArgs) -> Result<()> {
    match &args.command {
        PolicyCommand::Validate { path } => {
            let policy = Policy::load(path)?;
            println!(
                "valid policy {:?} (version {}, {} rules)",
                policy.name,
                policy.version,
                policy.rules.len()
            );
        }
    }
    Ok(())
}
