use aghv_sandbox::LinuxSandbox;
use anyhow::Result;
use clap::Args;
use serde_json::json;

#[derive(Debug, Args)]
pub struct DoctorArgs {}

pub fn doctor(_args: &DoctorArgs) -> Result<()> {
    let secure = LinuxSandbox::platform_support();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "platform": std::env::consts::OS,
            "secure_backend": secure,
            "unsafe_backend": {
                "name": "unsafe-local-process",
                "requires": ["--backend unsafe-local", "--allow-unsafe"],
            }
        }))?
    );
    Ok(())
}
