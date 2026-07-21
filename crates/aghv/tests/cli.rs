use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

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

fn task_paths(directory: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
    let workspace = directory.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    (
        workspace,
        directory.join("state"),
        directory.join("audit.jsonl"),
    )
}

fn submit_unsafe_echo(
    workspace: &std::path::Path,
    state: &std::path::Path,
    audit: &std::path::Path,
    value: &str,
) -> serde_json::Value {
    let output = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--",
        "echo",
        value,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn execute_unsafe_task(state: &std::path::Path, audit: &std::path::Path, task_id: &str) -> Output {
    run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "execute",
        task_id,
        "--allow-unsafe",
        "--json",
    ])
}

fn approve_task(state: &std::path::Path, audit: &std::path::Path, task_id: &str) {
    let output = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "approve",
        task_id,
        "--reason",
        "transaction reviewed by integration test",
        "--yes",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_task_command(
    state: &std::path::Path,
    audit: &std::path::Path,
    command: &str,
    task_id: &str,
    additional: &[&str],
) -> Output {
    let mut arguments = vec![
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        command,
        task_id,
    ];
    arguments.extend_from_slice(additional);
    run(&arguments)
}

fn verify_durable_task(state: &std::path::Path, task_id: &str) -> serde_json::Value {
    let output = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "verify",
        task_id,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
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
fn workspace_cannot_overlap_the_durable_control_store() {
    let directory = temporary_directory("control-overlap");
    let state = directory.join("state");
    let audit = directory.join("audit.jsonl");
    fs::create_dir_all(&state).unwrap();
    let output = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        state.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--",
        "true",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("overlaps workspace"));
    let _ignored = fs::remove_dir_all(directory);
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
fn durable_task_is_approved_and_executed_across_processes() {
    let directory = temporary_directory("durable-task");
    let (workspace, state, audit) = task_paths(&directory);
    let submitted = submit_unsafe_echo(&workspace, &state, &audit, "persisted-output");
    let task_id = submitted["task"]["request"]["task"]["id"].as_str().unwrap();
    let request_digest = submitted["task"]["request"]["request_digest"]
        .as_str()
        .unwrap();
    assert_eq!(submitted["task"]["state"]["status"], "awaiting_approval");

    let wrong_audit = directory.join("other-audit.jsonl");
    let rebound = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        wrong_audit.to_str().unwrap(),
        "approve",
        task_id,
        "--reason",
        "wrong evidence destination",
        "--yes",
    ]);
    assert!(!rebound.status.success());
    assert!(String::from_utf8_lossy(&rebound.stderr).contains("evidence paths are bound"));

    let premature = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "execute",
        task_id,
        "--allow-unsafe",
        "--json",
    ]);
    assert!(!premature.status.success());
    assert_eq!(premature.status.code(), Some(21));
    assert!(
        String::from_utf8_lossy(&premature.stderr).contains("requires an authenticated approval")
    );

    let approved = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "approve",
        task_id,
        "--approver",
        "cli-test",
        "--reason",
        "exact digest reviewed",
        "--yes",
    ]);
    assert!(approved.status.success());
    let approved: serde_json::Value = serde_json::from_slice(&approved.stdout).unwrap();
    assert_eq!(approved["state"]["status"], "ready");
    assert_eq!(
        approved["state"]["approval"]["request_digest"],
        request_digest
    );

    let missing_acknowledgement = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "execute",
        task_id,
        "--json",
    ]);
    assert!(!missing_acknowledgement.status.success());
    assert!(String::from_utf8_lossy(&missing_acknowledgement.stderr)
        .contains("also requires --allow-unsafe"));

    let executed = execute_unsafe_task(&state, &audit, task_id);
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    let executed: serde_json::Value = serde_json::from_slice(&executed.stdout).unwrap();
    assert_eq!(executed["status"], "completed");
    let stdout_path = PathBuf::from(executed["outcome"]["stdout_path"].as_str().unwrap());
    assert_eq!(
        fs::read_to_string(stdout_path).unwrap(),
        "persisted-output\n"
    );
    let verified = verify_durable_task(&state, task_id);
    assert_eq!(verified["status"], "completed");
    assert!(verified["audit_events"].as_u64().unwrap() >= 10);
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn transactional_workspace_stages_applies_rolls_back_and_replays() {
    let directory = temporary_directory("transaction-lifecycle");
    let (workspace, state, audit) = task_paths(&directory);
    fs::write(workspace.join("original.txt"), "original\n").unwrap();
    fs::write(workspace.join("removed.txt"), "remove me\n").unwrap();

    let submitted = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--grant",
        "fs.write:/workspace/**",
        "--",
        "sh",
        "-c",
        "printf 'changed\\n' > original.txt; printf 'added\\n' > added.txt; rm removed.txt",
    ]);
    assert!(
        submitted.status.success(),
        "{}",
        String::from_utf8_lossy(&submitted.stderr)
    );
    let submitted: serde_json::Value = serde_json::from_slice(&submitted.stdout).unwrap();
    let task_id = submitted["task"]["request"]["task"]["id"].as_str().unwrap();
    let base_snapshot_id = submitted["task"]["state"]["workspace_transaction"]["base_snapshot"]
        ["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        submitted["task"]["request"]["requirements"]["workspace_mode"],
        "transactional"
    );

    approve_task(&state, &audit, task_id);
    let executed = execute_unsafe_task(&state, &audit, task_id);
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );

    // Transactional execution never mutates the source tree directly.
    assert_eq!(
        fs::read_to_string(workspace.join("original.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("removed.txt")).unwrap(),
        "remove me\n"
    );
    assert!(!workspace.join("added.txt").exists());

    let diff = run_task_command(&state, &audit, "diff", task_id, &[]);
    assert!(diff.status.success());
    let diff: serde_json::Value = serde_json::from_slice(&diff.stdout).unwrap();
    assert_eq!(diff["summary"]["added"], 1);
    assert_eq!(diff["summary"]["removed"], 1);
    assert_eq!(diff["summary"]["modified"], 1);
    let snapshots = run_task_command(&state, &audit, "snapshots", task_id, &[]);
    assert!(snapshots.status.success());
    let snapshots: serde_json::Value = serde_json::from_slice(&snapshots.stdout).unwrap();
    assert_eq!(snapshots.as_array().unwrap().len(), 2);
    assert_eq!(snapshots[0]["id"], base_snapshot_id);

    let apply = run_task_command(&state, &audit, "apply", task_id, &["--yes"]);
    assert!(
        apply.status.success(),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(
        applied["state"]["workspace_transaction"]["status"],
        "applied"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("original.txt")).unwrap(),
        "changed\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("added.txt")).unwrap(),
        "added\n"
    );
    assert!(!workspace.join("removed.txt").exists());

    let rollback = run_task_command(&state, &audit, "rollback", task_id, &["--yes"]);
    assert!(
        rollback.status.success(),
        "{}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    let rolled_back: serde_json::Value = serde_json::from_slice(&rollback.stdout).unwrap();
    assert_eq!(
        rolled_back["state"]["workspace_transaction"]["status"],
        "rolled_back"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("original.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("removed.txt")).unwrap(),
        "remove me\n"
    );
    assert!(!workspace.join("added.txt").exists());

    let replay = run_task_command(&state, &audit, "replay", task_id, &[]);
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_ne!(
        replay["task"]["request"]["task"]["id"],
        submitted["task"]["request"]["task"]["id"]
    );
    assert_eq!(
        replay["task"]["request"]["requirements"]["transaction"]["base_snapshot"]["id"],
        base_snapshot_id
    );
    assert_eq!(
        replay["task"]["request"]["task"]["metadata"]["aghv.replay.source_task"],
        task_id
    );

    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn transactional_apply_rejects_source_workspace_drift() {
    let directory = temporary_directory("transaction-drift");
    let (workspace, state, audit) = task_paths(&directory);
    fs::write(workspace.join("file.txt"), "base").unwrap();
    let submitted = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--grant",
        "fs.write:/workspace/**",
        "--",
        "sh",
        "-c",
        "printf staged > file.txt",
    ]);
    assert!(submitted.status.success());
    let submitted: serde_json::Value = serde_json::from_slice(&submitted.stdout).unwrap();
    let task_id = submitted["task"]["request"]["task"]["id"].as_str().unwrap();
    approve_task(&state, &audit, task_id);
    assert!(execute_unsafe_task(&state, &audit, task_id)
        .status
        .success());

    fs::write(workspace.join("file.txt"), "operator edit").unwrap();
    let apply = run_task_command(&state, &audit, "apply", task_id, &["--yes"]);
    assert!(!apply.status.success());
    assert!(
        String::from_utf8_lossy(&apply.stderr).contains("workspace changed"),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("file.txt")).unwrap(),
        "operator edit"
    );
    let shown = run_task_command(&state, &audit, "show", task_id, &[]);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(
        shown["state"]["workspace_transaction"]["status"],
        "changes_captured"
    );
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn missing_durable_task_uses_the_stable_not_found_exit_code() {
    let directory = temporary_directory("missing-task");
    let state = directory.join("state");
    let output = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "show",
        "00000000-0000-0000-0000-000000000000",
    ]);
    assert_eq!(output.status.code(), Some(20));
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not exist"));
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn audit_reconcile_repairs_an_unacknowledged_idempotent_delivery() {
    let directory = temporary_directory("audit-reconcile");
    let (workspace, state, audit) = task_paths(&directory);
    let submitted = submit_unsafe_echo(&workspace, &state, &audit, "reconcile");
    let task_id = submitted["task"]["request"]["task"]["id"].as_str().unwrap();
    let state_file = state.join("tasks").join(task_id).join("state.json");
    let mut persisted: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
    let last = persisted["audit_events"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last.as_object_mut().unwrap().remove("delivered_at");
    last.as_object_mut().unwrap().remove("record_sequence");
    last.as_object_mut().unwrap().remove("record_hash");
    fs::write(&state_file, serde_json::to_vec_pretty(&persisted).unwrap()).unwrap();

    let reconciled = run(&["audit", "reconcile", "--state-dir", state.to_str().unwrap()]);
    assert!(
        reconciled.status.success(),
        "{}",
        String::from_utf8_lossy(&reconciled.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&reconciled.stdout).unwrap();
    assert_eq!(value["reconciliation"][0]["already_present"], 1);
    assert_eq!(value["verification"][0]["task_id"], task_id);
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
fn waiting_executor_observes_approval_from_another_process() {
    let directory = temporary_directory("waiting-approval");
    let (workspace, state, audit) = task_paths(&directory);
    let submitted = submit_unsafe_echo(&workspace, &state, &audit, "approved-later");
    let task_id = submitted["task"]["request"]["task"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let child = Command::new(binary())
        .args([
            "task",
            "--state-dir",
            state.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
            "execute",
            &task_id,
            "--wait",
            "--wait-timeout-secs",
            "5",
            "--allow-unsafe",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let approval = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "approve",
        &task_id,
        "--reason",
        "approved while executor waits",
        "--yes",
    ]);
    assert!(approval.status.success());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "completed");
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
#[cfg(unix)]
fn running_task_can_be_cancelled_from_another_process() {
    let directory = temporary_directory("durable-cancel");
    let (workspace, state, audit) = task_paths(&directory);
    let submit = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--wall-time-secs",
        "10",
        "--",
        "sh",
        "-c",
        "sleep 10",
    ]);
    assert!(submit.status.success());
    let submitted: serde_json::Value = serde_json::from_slice(&submit.stdout).unwrap();
    let task_id = submitted["task"]["request"]["task"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "approve",
        &task_id,
        "--reason",
        "long task reviewed",
        "--yes",
    ])
    .status
    .success());

    let child = Command::new(binary())
        .args([
            "task",
            "--state-dir",
            state.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
            "execute",
            &task_id,
            "--allow-unsafe",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut running = false;
    let state_file = state.join("tasks").join(&task_id).join("state.json");
    for _ in 0..100 {
        if let Ok(contents) = fs::read(&state_file) {
            let value: serde_json::Value = serde_json::from_slice(&contents).unwrap();
            if value["status"] == "running" {
                running = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(running, "task never acquired its execution lease");
    let cancelled = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "cancel",
        &task_id,
        "--reason",
        "test cancellation",
    ]);
    assert!(cancelled.status.success());
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let shown = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "show",
        &task_id,
    ]);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["state"]["status"], "cancelled");
    assert_eq!(
        shown["state"]["outcome"]["termination"]["kind"],
        "cancelled"
    );
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}

#[test]
#[cfg(unix)]
fn recovery_terminates_the_abandoned_worker_process_group() {
    let directory = temporary_directory("durable-recovery");
    let (workspace, state, audit) = task_paths(&directory);
    let submit = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--backend",
        "unsafe-local",
        "--allow-unsafe",
        "--wall-time-secs",
        "30",
        "--",
        "sh",
        "-c",
        "sleep 30",
    ]);
    assert!(submit.status.success());
    let submitted: serde_json::Value = serde_json::from_slice(&submit.stdout).unwrap();
    let task_id = submitted["task"]["request"]["task"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "approve",
        &task_id,
        "--reason",
        "crash recovery test",
        "--yes",
    ])
    .status
    .success());

    let mut executor = Command::new(binary())
        .args([
            "task",
            "--state-dir",
            state.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
            "execute",
            &task_id,
            "--allow-unsafe",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let state_file = state.join("tasks").join(&task_id).join("state.json");
    let mut process_group = None;
    for _ in 0..100 {
        if let Ok(contents) = fs::read(&state_file) {
            let value: serde_json::Value = serde_json::from_slice(&contents).unwrap();
            process_group = value["lease"]["worker_process_group"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok());
            if value["status"] == "running" && process_group.is_some() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let process_group = process_group.expect("worker process group was not persisted");
    assert!(process_group_is_alive(process_group));

    executor.kill().unwrap();
    let _status = executor.wait().unwrap();
    let recovered = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "recover",
        &task_id,
        "--reason",
        "executor was terminated by the test",
        "--yes",
    ]);
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let recovered: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_recovered_transaction(&recovered);
    assert!(!process_group_is_alive(process_group));
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}

#[cfg(unix)]
fn process_group_is_alive(process_group: u32) -> bool {
    let process_group = i32::try_from(process_group).unwrap();
    // SAFETY: signal zero only checks whether the recorded test process group exists.
    let result = unsafe { libc::kill(-process_group, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn assert_recovered_transaction(recovered: &serde_json::Value) {
    assert_eq!(recovered["state"]["status"], "failed");
    assert!(recovered["state"]["lease"].is_null());
    assert_eq!(
        recovered["state"]["workspace_transaction"]["status"],
        "aborted"
    );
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

    let state = directory.join("state");
    let quota_submit = run(&[
        "task",
        "--state-dir",
        state.to_str().unwrap(),
        "--audit-log",
        audit.to_str().unwrap(),
        "submit",
        "--workspace",
        workspace.to_str().unwrap(),
        "--disk-write-mib",
        "2",
        "--grant",
        "fs.write:/workspace/**",
        "--",
        "sh",
        "-c",
        "i=0; while [ \"$i\" -lt 50000 ]; do printf 0123456789012345678901234567890123456789012345678901234567890123 || exit 42; i=$((i+1)); done > /workspace/quota.bin",
    ]);
    assert!(
        quota_submit.status.success(),
        "{}",
        String::from_utf8_lossy(&quota_submit.stderr)
    );
    let quota_submit: serde_json::Value = serde_json::from_slice(&quota_submit.stdout).unwrap();
    let quota_task_id = quota_submit["task"]["request"]["task"]["id"]
        .as_str()
        .unwrap();
    assert_eq!(quota_submit["task"]["state"]["status"], "ready");
    let quota_execute = run_task_command(&state, &audit, "execute", quota_task_id, &["--json"]);
    assert!(!quota_execute.status.success());
    assert!(!workspace.join("quota.bin").exists());
    let quota_task = run_task_command(&state, &audit, "show", quota_task_id, &[]);
    let quota_task: serde_json::Value = serde_json::from_slice(&quota_task.stdout).unwrap();
    assert_eq!(quota_task["state"]["status"], "failed");
    assert_eq!(
        quota_task["state"]["workspace_transaction"]["status"],
        "changes_captured"
    );
    assert!(
        quota_task["state"]["workspace_transaction"]["changeset"]["summary"]
            ["resulting_file_bytes"]
            .as_u64()
            .unwrap()
            < 3_200_000
    );
    assert!(aghv_audit::verify_file(&audit).is_ok());
    let _ignored = fs::remove_dir_all(directory);
}
