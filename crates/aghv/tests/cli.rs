use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_aghv")
}

fn temporary_directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("aghv-cli-test-{}-{name}", std::process::id()));
    let _ignored = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn run(arguments: &[&str]) -> Output {
    Command::new(binary()).args(arguments).output().unwrap()
}

#[test]
fn doctor_reports_backend_support_as_json() {
    let output = run(&["doctor"]);
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value.get("secure_backend").is_some());
}

#[test]
fn unsafe_backend_requires_double_acknowledgement_and_is_audited() {
    let directory = temporary_directory("unsafe-rejected");
    let workspace = directory.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let audit = directory.join("audit.jsonl");
    let output = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--",
        "true",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-unsafe"));

    let verify = run(&["audit", "verify", "--audit-log", audit.to_str().unwrap()]);
    assert!(verify.status.success());
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn unsafe_backend_runs_only_when_explicitly_acknowledged() {
    let directory = temporary_directory("unsafe-allowed");
    let workspace = directory.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let audit = directory.join("audit.jsonl");
    let output = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--",
        "echo",
        "hello",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello");

    let records = aghv_audit::verify_file(&audit).unwrap();
    assert!(records
        .iter()
        .any(|record| matches!(record.event, aghv_audit::AuditEvent::BackendSelected { .. })));
    assert!(records.iter().any(|record| matches!(
        &record.event,
        aghv_audit::AuditEvent::TaskFinished {
            stdout_bytes: 6,
            stdout_sha256,
            ..
        } if stdout_sha256.len() == 64
    )));
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn audit_log_cannot_be_placed_inside_the_workspace() {
    let workspace = temporary_directory("audit-inside-workspace");
    let audit = workspace.join("audit.jsonl");
    let output = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--",
        "true",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("inside workspace"));
    let _ignored = fs::remove_dir_all(workspace);
}

#[test]
fn versioned_policy_file_is_validated_and_explained() {
    let directory = temporary_directory("policy");
    let policy = directory.join("policy.toml");
    fs::write(
        &policy,
        r#"
version = 1
name = "test-policy"
default_action = "deny"

[[rules]]
name = "workspace-read"
capability = "fs.read:/workspace/**"
action = "allow"
"#,
    )
    .unwrap();
    assert!(run(&["policy", "validate", policy.to_str().unwrap()])
        .status
        .success());
    let check = run(&[
        "check",
        "--workspace",
        directory.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--grant",
        "fs.read:/workspace/input.txt",
        "--",
        "true",
    ]);
    assert!(check.status.success());
    let value: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(value["evaluation"]["decision"]["verdict"], "allow");
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
#[cfg(target_os = "linux")]
fn secure_backend_enforces_workspace_visibility() {
    if std::env::var_os("AGHV_REQUIRE_SECURE_TESTS").is_none() {
        return;
    }
    let directory = temporary_directory("secure-enforcement");
    let workspace = directory.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("input.txt"), "sandboxed\n").unwrap();
    let audit = directory.join("audit.jsonl");
    let allowed = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--grant",
        "fs.read:/workspace/**",
        "--",
        "head",
        "-n",
        "1",
        "/workspace/input.txt",
    ]);
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&allowed.stdout), "sandboxed\n");

    let write_only_read = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--grant",
        "fs.write:/workspace/**",
        "--",
        "head",
        "-n",
        "1",
        "/workspace/input.txt",
    ]);
    assert!(!write_only_read.status.success());

    let write = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--grant",
        "fs.write:/workspace/**",
        "--",
        "sh",
        "-c",
        "printf changed > /workspace/output.txt",
    ]);
    assert!(
        write.status.success(),
        "{}",
        String::from_utf8_lossy(&write.stderr)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("output.txt")).unwrap(),
        "changed"
    );

    let denied = run(&[
        "run",
        "--workspace",
        workspace.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "--",
        "head",
        "-n",
        "1",
        "/etc/passwd",
    ]);
    assert!(!denied.status.success());
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("root:"));
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}
