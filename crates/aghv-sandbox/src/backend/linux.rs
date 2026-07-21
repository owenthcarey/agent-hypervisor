//! Linux kernel-enforced sandbox backend.
//!
//! Bubblewrap constructs empty namespaces; the hidden sandbox init installs
//! rlimits, Landlock, and seccomp before replacing itself with the task.

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use aghv_core::Capability;
#[cfg(target_os = "linux")]
use aghv_core::{CapabilityKind, ResourceLimits};
use aghv_executor::{BackendClass, ExecutionPlan, MinimumSecurity, WorkspaceMode};
#[cfg(target_os = "linux")]
use aghv_snapshot::{FileSnapshotStore, SnapshotError, SnapshotId, SnapshotRef};
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::supervisor::supervise;
use crate::{
    BackendSupport, ExecutionControl, ExecutionReport, Sandbox, SandboxError, SecurityLevel,
};

#[derive(Debug, Clone)]
pub struct LinuxSandbox {
    helper_executable: PathBuf,
}

impl LinuxSandbox {
    pub fn new(helper_executable: PathBuf) -> Self {
        Self { helper_executable }
    }

    pub fn platform_support() -> BackendSupport {
        #[cfg(target_os = "linux")]
        {
            let mut notes = vec![
                "filesystem access is enforced by mount namespaces and Landlock".into(),
                "outbound networking is disabled by seccomp".into(),
            ];
            let bwrap = find_in_path("bwrap");
            let namespaces_available = bwrap.as_deref().is_some_and(sandbox_namespaces_available);
            let abi = landlock_abi();
            let available = namespaces_available && abi.as_ref().is_ok_and(|version| *version >= 3);
            if let Some(bwrap) = bwrap.as_deref() {
                if !namespaces_available {
                    notes.push(
                        "bubblewrap could not construct the required user and mount namespaces"
                            .into(),
                    );
                } else if network_namespace_available(bwrap) {
                    notes.push("an isolated network namespace is also available".into());
                } else {
                    notes.push(
                        "the host denied network namespace setup; seccomp remains the network boundary"
                            .into(),
                    );
                }
            } else {
                notes.push("bubblewrap executable was not found in PATH".into());
            }
            match abi {
                Ok(version) => notes.push(format!("Landlock ABI {version} detected")),
                Err(error) => notes.push(error.to_string()),
            }
            BackendSupport {
                backend: "linux-landlock".into(),
                security_level: if available {
                    SecurityLevel::KernelEnforced
                } else {
                    SecurityLevel::Unavailable
                },
                available,
                unsupported_capabilities: Vec::new(),
                unsupported_limits: Vec::new(),
                plan_rejections: Vec::new(),
                notes,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            BackendSupport {
                backend: "linux-landlock".into(),
                security_level: SecurityLevel::Unavailable,
                available: false,
                unsupported_capabilities: Vec::new(),
                unsupported_limits: Vec::new(),
                plan_rejections: Vec::new(),
                notes: vec!["the secure local backend currently requires Linux".into()],
            }
        }
    }
}

impl Sandbox for LinuxSandbox {
    fn backend_name(&self) -> &'static str {
        "linux-landlock"
    }

    fn support(&self, plan: &ExecutionPlan) -> BackendSupport {
        let mut support = Self::platform_support();
        if plan.requirements().backend != BackendClass::SecureLocal
            || plan.requirements().minimum_security != MinimumSecurity::KernelEnforced
        {
            support
                .plan_rejections
                .push("execution plan does not require the secure local backend class".into());
        }
        for capability in plan.capabilities().iter() {
            let supported = match capability {
                Capability::FsRead(path) | Capability::FsWrite(path) => {
                    let supported_scope = path == "/workspace"
                        || path.starts_with("/workspace/")
                        || path.starts_with("/workspace/*");
                    if supported_scope {
                        let validation = match plan.requirements().workspace_mode {
                            WorkspaceMode::Direct => {
                                validate_workspace_scope(plan.workspace(), path)
                            }
                            WorkspaceMode::Transactional => {
                                validate_transactional_scope(plan, path)
                            }
                        };
                        if let Err(error) = validation {
                            support.plan_rejections.push(error);
                        }
                    }
                    supported_scope
                }
                Capability::ProcSpawn(pattern) => !pattern.contains('*'),
                Capability::NetConnect(_)
                | Capability::CredentialRead(_)
                | Capability::ServiceInvoke(_) => false,
            };
            if !supported
                && !support
                    .unsupported_capabilities
                    .contains(&capability.kind())
            {
                support.unsupported_capabilities.push(capability.kind());
            }
        }
        if plan.spec().limits.disk_write_bytes.is_some() {
            if plan.requirements().workspace_mode != WorkspaceMode::Transactional {
                support
                    .unsupported_limits
                    .push("disk_write_bytes requires transactional workspace mode".into());
            }
            #[cfg(target_os = "linux")]
            if let Some(bwrap) = find_in_path("bwrap") {
                if !sized_tmpfs_available(&bwrap) {
                    support.plan_rejections.push(
                        "Bubblewrap could not construct a byte-limited transactional tmpfs".into(),
                    );
                }
            }
        }
        if plan.requirements().workspace_mode == WorkspaceMode::Transactional {
            if plan.transaction().is_none() {
                support
                    .plan_rejections
                    .push("transactional plan has no snapshot binding".into());
            }
            #[cfg(target_os = "linux")]
            if let Some(binding) = plan.transaction() {
                match FileSnapshotStore::open(&binding.snapshot_store)
                    .and_then(|store| store.verify_ref(&binding.base_snapshot))
                {
                    Ok(_) => {}
                    Err(error) => support
                        .plan_rejections
                        .push(format!("transaction base snapshot is invalid: {error}")),
                }
            }
        }
        if !self.helper_executable.is_file() {
            support.available = false;
            support.security_level = SecurityLevel::Unavailable;
            support.notes.push(format!(
                "sandbox init helper {} is unavailable",
                self.helper_executable.display()
            ));
        }
        support
    }

    fn execute_controlled(
        &self,
        plan: &ExecutionPlan,
        control: &dyn ExecutionControl,
    ) -> Result<ExecutionReport, SandboxError> {
        let support = self.support(plan);
        if !support.can_execute() {
            return Err(SandboxError::Unsupported(format_support_failure(&support)));
        }
        #[cfg(target_os = "linux")]
        {
            let staged_helper = StagedHelper::create(&self.helper_executable, plan.spec().id)?;
            let command = build_bwrap_command(plan, staged_helper.path())?;
            let mut report = supervise(command, plan, self.backend_name(), control)?;
            if let Some(binding) = plan.transaction() {
                let store = FileSnapshotStore::open(&binding.snapshot_store)
                    .map_err(|error| SandboxError::Workspace(error.to_string()))?;
                match store.load(binding.result_snapshot_id) {
                    Ok(snapshot) => {
                        if snapshot.task_id != plan.spec().id {
                            return Err(SandboxError::Workspace(
                                "result snapshot belongs to another task".into(),
                            ));
                        }
                        report.workspace_snapshot = Some(SnapshotRef::from(&snapshot));
                    }
                    Err(SnapshotError::NotFound(_))
                        if matches!(
                            report.termination,
                            crate::TerminationReason::WallTimeExceeded
                                | crate::TerminationReason::Cancelled
                        ) => {}
                    Err(error) => return Err(SandboxError::Workspace(error.to_string())),
                }
            }
            Ok(report)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (plan, control);
            Err(SandboxError::Unsupported(
                "the secure local backend currently requires Linux".into(),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
struct StagedHelper {
    path: PathBuf,
}

#[cfg(target_os = "linux")]
impl StagedHelper {
    fn create(source: &Path, task_id: aghv_core::TaskId) -> Result<Self, SandboxError> {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let path = Path::new("/tmp").join(format!("aghv-init-{}-{task_id}", std::process::id()));
        let mut source_file = std::fs::File::open(source).map_err(|error| {
            SandboxError::Setup(format!("open sandbox init {}: {error}", source.display()))
        })?;
        let mut destination = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o500)
            .open(&path)
            .map_err(|error| {
                SandboxError::Setup(format!("stage sandbox init {}: {error}", path.display()))
            })?;
        let staged = Self { path };
        std::io::copy(&mut source_file, &mut destination)?;
        destination.sync_all()?;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o500))?;
        Ok(staged)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(target_os = "linux")]
impl Drop for StagedHelper {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_file(&self.path);
    }
}

fn format_support_failure(support: &BackendSupport) -> String {
    let mut reasons = support.notes.clone();
    reasons.extend(
        support
            .unsupported_capabilities
            .iter()
            .map(|kind| format!("unsupported capability: {kind}")),
    );
    reasons.extend(
        support
            .unsupported_limits
            .iter()
            .map(|limit| format!("unsupported limit: {limit}")),
    );
    reasons.extend(support.plan_rejections.iter().cloned());
    reasons.join("; ")
}

fn validate_workspace_scope(workspace: &Path, pattern: &str) -> Result<(), String> {
    let root = pattern
        .strip_suffix("/**")
        .or_else(|| pattern.strip_suffix("/*"))
        .unwrap_or(pattern);
    let relative = root
        .strip_prefix("/workspace")
        .ok_or_else(|| format!("filesystem capability is outside /workspace: {pattern}"))?
        .trim_start_matches('/');
    let candidate = workspace.join(relative);
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| {
        format!(
            "filesystem capability root {} is unavailable: {error}",
            candidate.display()
        )
    })?;
    if !canonical.starts_with(workspace) {
        return Err(format!(
            "filesystem capability root {} resolves outside the workspace",
            candidate.display()
        ));
    }
    Ok(())
}

fn validate_transactional_scope(plan: &ExecutionPlan, pattern: &str) -> Result<(), String> {
    let binding = plan
        .transaction()
        .ok_or_else(|| "transactional plan has no snapshot binding".to_owned())?;
    let root = pattern
        .strip_suffix("/**")
        .or_else(|| pattern.strip_suffix("/*"))
        .unwrap_or(pattern);
    if root == "/workspace" {
        return Ok(());
    }
    let relative = root
        .strip_prefix("/workspace/")
        .ok_or_else(|| format!("filesystem capability is outside /workspace: {pattern}"))?;
    let store = aghv_snapshot::FileSnapshotStore::open(&binding.snapshot_store)
        .map_err(|error| error.to_string())?;
    let snapshot = store
        .verify_ref(&binding.base_snapshot)
        .map_err(|error| error.to_string())?;
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.path == relative)
        .ok_or_else(|| {
            format!("filesystem capability root /workspace/{relative} is unavailable")
        })?;
    if matches!(entry.kind, aghv_snapshot::EntryKind::Symlink { .. }) {
        return Err(format!(
            "filesystem capability root /workspace/{relative} may not be a symlink"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxInitConfig {
    command: Vec<String>,
    capabilities: Vec<Capability>,
    limits: ResourceLimits,
    transaction: Option<SandboxTransactionConfig>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxTransactionConfig {
    task_id: aghv_core::TaskId,
    snapshot_store: PathBuf,
    base_snapshot: SnapshotRef,
    result_snapshot_id: SnapshotId,
}

#[cfg(target_os = "linux")]
fn build_bwrap_command(plan: &ExecutionPlan, helper: &Path) -> Result<Command, SandboxError> {
    let bwrap = find_in_path("bwrap")
        .ok_or_else(|| SandboxError::MissingDependency("bubblewrap (bwrap)".into()))?;
    let config = SandboxInitConfig {
        command: plan.spec().command.clone(),
        capabilities: plan.capabilities().iter().cloned().collect(),
        limits: effective_limits(&plan.spec().limits),
        transaction: plan.transaction().map(|binding| SandboxTransactionConfig {
            task_id: plan.spec().id,
            snapshot_store: PathBuf::from("/run/aghv/snapshots"),
            base_snapshot: binding.base_snapshot.clone(),
            result_snapshot_id: binding.result_snapshot_id,
        }),
    };
    let config = serde_json::to_string(&config)
        .map_err(|error| SandboxError::Setup(format!("serialize init config: {error}")))?;
    let mut command = Command::new(bwrap);
    command.args([
        "--die-with-parent",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]);
    if network_namespace_available(command.get_program().as_ref()) {
        command.arg("--unshare-net");
    }
    command.args([
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/run",
        "--dir",
        "/run/aghv",
        "--dir",
        "/workspace",
    ]);
    add_runtime_mounts(&mut command);

    match plan.requirements().workspace_mode {
        WorkspaceMode::Direct => {
            let has_read = plan.capabilities().contains_kind(CapabilityKind::FsRead);
            let has_write = plan.capabilities().contains_kind(CapabilityKind::FsWrite);
            if has_read || has_write {
                command.arg(if has_write { "--bind" } else { "--ro-bind" });
                command.arg(plan.workspace()).arg("/workspace");
            }
        }
        WorkspaceMode::Transactional => {
            let binding = plan.transaction().ok_or_else(|| {
                SandboxError::Setup("transactional plan has no snapshot binding".into())
            })?;
            if let Some(quota) = plan.spec().limits.disk_write_bytes {
                command.arg("--size").arg(quota.to_string());
            }
            command.arg("--tmpfs").arg("/workspace");
            command
                .arg("--bind")
                .arg(&binding.snapshot_store)
                .arg("/run/aghv/snapshots");
        }
    }
    command
        .arg("--ro-bind")
        .arg(helper)
        .arg("/run/aghv/init")
        .args([
            "--setenv",
            "AGHV_INIT_CONFIG",
            &config,
            "--chdir",
            "/workspace",
            "/run/aghv/init",
            "__sandbox-init",
        ]);
    Ok(command)
}

#[cfg(target_os = "linux")]
fn sandbox_namespaces_available(bwrap: &Path) -> bool {
    run_bwrap_probe(
        bwrap,
        &[
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "/bin/true",
        ],
    )
}

#[cfg(target_os = "linux")]
fn network_namespace_available(bwrap: &Path) -> bool {
    run_bwrap_probe(
        bwrap,
        &[
            "--die-with-parent",
            "--unshare-user",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "/bin/true",
        ],
    )
}

#[cfg(target_os = "linux")]
fn sized_tmpfs_available(bwrap: &Path) -> bool {
    run_bwrap_probe(
        bwrap,
        &[
            "--die-with-parent",
            "--unshare-user",
            "--ro-bind",
            "/",
            "/",
            "--size",
            "1048576",
            "--tmpfs",
            "/tmp",
            "/bin/true",
        ],
    )
}

#[cfg(target_os = "linux")]
fn run_bwrap_probe(bwrap: &Path, arguments: &[&str]) -> bool {
    Command::new(bwrap)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(target_os = "linux")]
fn effective_limits(configured: &ResourceLimits) -> ResourceLimits {
    let defaults = ResourceLimits::strict();
    ResourceLimits {
        wall_time: configured.wall_time.or(defaults.wall_time),
        cpu_time: configured.cpu_time.or(defaults.cpu_time),
        memory_bytes: configured.memory_bytes.or(defaults.memory_bytes),
        disk_write_bytes: configured.disk_write_bytes,
        max_processes: configured.max_processes.or(defaults.max_processes),
        network_egress_bytes: configured.network_egress_bytes,
        output_bytes: configured.output_bytes.or(defaults.output_bytes),
    }
}

#[cfg(target_os = "linux")]
fn add_runtime_mounts(command: &mut Command) {
    for path in ["/usr", "/etc/ld.so.cache"] {
        if Path::new(path).exists() {
            command.args(["--ro-bind", path, path]);
        }
    }
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let source = Path::new(path);
        if let Ok(target) = std::fs::read_link(source) {
            command.arg("--symlink").arg(target).arg(path);
        } else if source.exists() {
            command.args(["--ro-bind", path, path]);
        }
    }
}

#[cfg(target_os = "linux")]
fn find_in_path(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
    })
}

/// Entry point used by the hidden `__sandbox-init` command.
pub fn run_sandbox_init() -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        sandbox_init_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SandboxError::Unsupported(
            "sandbox init is only available on Linux".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn sandbox_init_linux() -> Result<(), SandboxError> {
    use std::os::unix::process::CommandExt;

    let encoded = std::env::var("AGHV_INIT_CONFIG")
        .map_err(|_| SandboxError::Setup("missing sandbox init configuration".into()))?;
    std::env::remove_var("AGHV_INIT_CONFIG");
    let config: SandboxInitConfig = serde_json::from_str(&encoded)
        .map_err(|error| SandboxError::Setup(format!("parse init config: {error}")))?;
    if let Some(transaction) = config.transaction.clone() {
        return run_transactional_init(config, &transaction);
    }
    let (program, arguments) = config
        .command
        .split_first()
        .ok_or_else(|| SandboxError::Setup("empty command".into()))?;
    let program = resolve_executable(program)?;
    apply_resource_limits(&config.limits)?;
    apply_landlock(&program, &config.capabilities)?;
    apply_seccomp()?;

    let error = Command::new(program).args(arguments).exec();
    Err(SandboxError::Setup(format!("exec task command: {error}")))
}

#[cfg(target_os = "linux")]
fn run_transactional_init(
    mut config: SandboxInitConfig,
    transaction: &SandboxTransactionConfig,
) -> Result<(), SandboxError> {
    let store = FileSnapshotStore::open(&transaction.snapshot_store)
        .map_err(|error| SandboxError::Workspace(error.to_string()))?;
    store
        .materialize(&transaction.base_snapshot, Path::new("/workspace"))
        .map_err(|error| SandboxError::Workspace(error.to_string()))?;

    config.transaction = None;
    let encoded = serde_json::to_string(&config)
        .map_err(|error| SandboxError::Setup(format!("serialize task init config: {error}")))?;
    let status = Command::new("/run/aghv/init")
        .arg("__sandbox-init")
        .env("AGHV_INIT_CONFIG", encoded)
        .status()
        .map_err(SandboxError::Spawn)?;
    terminate_transaction_descendants()?;
    store
        .capture_with_id(
            transaction.result_snapshot_id,
            transaction.task_id,
            "workspace-result",
            Path::new("/workspace"),
        )
        .map_err(|error| SandboxError::Workspace(error.to_string()))?;
    exit_with_status(status)
}

#[cfg(target_os = "linux")]
fn terminate_transaction_descendants() -> Result<(), SandboxError> {
    let current = std::process::id();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        if pid <= 1 || pid == current {
            continue;
        }
        let native = i32::try_from(pid).unwrap_or(i32::MAX);
        // SAFETY: the PID came from this isolated PID namespace and SIGKILL
        // prevents descendants from racing result capture.
        let result = unsafe { libc::kill(native, libc::SIGKILL) };
        if result == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(SandboxError::Io(error));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn exit_with_status(status: std::process::ExitStatus) -> ! {
    use std::os::unix::process::ExitStatusExt as _;

    if let Some(code) = status.code() {
        std::process::exit(code);
    }
    let signal = status.signal().unwrap_or(libc::SIGKILL);
    // SAFETY: restoring the default disposition and raising the child's signal
    // makes Bubblewrap propagate the same shell-compatible termination status.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
    std::process::exit(128 + signal)
}

#[cfg(target_os = "linux")]
fn resolve_executable(program: &str) -> Result<PathBuf, SandboxError> {
    let candidate = if program.contains('/') {
        PathBuf::from(program)
    } else {
        find_in_path(program).ok_or_else(|| {
            SandboxError::Setup(format!(
                "executable {program:?} was not found in sandbox PATH"
            ))
        })?
    };
    std::fs::canonicalize(&candidate).map_err(|error| {
        SandboxError::Setup(format!(
            "resolve executable {}: {error}",
            candidate.display()
        ))
    })
}

#[cfg(target_os = "linux")]
fn apply_resource_limits(limits: &ResourceLimits) -> Result<(), SandboxError> {
    if let Some(cpu) = limits.cpu_time {
        set_rlimit(libc::RLIMIT_CPU, cpu.as_secs().max(1))?;
    }
    if let Some(memory) = limits.memory_bytes {
        // Address-space limiting is conservative: RSS can never exceed it.
        set_rlimit(libc::RLIMIT_AS, memory)?;
    }
    if let Some(processes) = limits.max_processes {
        set_rlimit(libc::RLIMIT_NPROC, u64::from(processes))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_rlimit(resource: libc::__rlimit_resource_t, value: u64) -> Result<(), SandboxError> {
    let value: libc::rlim_t = value;
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: limit points to an initialized rlimit and resource is a known constant.
    if unsafe { libc::setrlimit(resource, &raw const limit) } == -1 {
        return Err(SandboxError::Setup(format!(
            "setrlimit({resource}): {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
const LL_EXECUTE: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const LL_WRITE_FILE: u64 = 1 << 1;
#[cfg(target_os = "linux")]
const LL_READ_FILE: u64 = 1 << 2;
#[cfg(target_os = "linux")]
const LL_READ_DIR: u64 = 1 << 3;
#[cfg(target_os = "linux")]
const LL_REMOVE_DIR: u64 = 1 << 4;
#[cfg(target_os = "linux")]
const LL_REMOVE_FILE: u64 = 1 << 5;
#[cfg(target_os = "linux")]
const LL_MAKE_CHAR: u64 = 1 << 6;
#[cfg(target_os = "linux")]
const LL_MAKE_DIR: u64 = 1 << 7;
#[cfg(target_os = "linux")]
const LL_MAKE_REG: u64 = 1 << 8;
#[cfg(target_os = "linux")]
const LL_MAKE_SOCK: u64 = 1 << 9;
#[cfg(target_os = "linux")]
const LL_MAKE_FIFO: u64 = 1 << 10;
#[cfg(target_os = "linux")]
const LL_MAKE_BLOCK: u64 = 1 << 11;
#[cfg(target_os = "linux")]
const LL_MAKE_SYM: u64 = 1 << 12;
#[cfg(target_os = "linux")]
const LL_REFER: u64 = 1 << 13;
#[cfg(target_os = "linux")]
const LL_TRUNCATE: u64 = 1 << 14;
#[cfg(target_os = "linux")]
const LL_IOCTL_DEV: u64 = 1 << 15;

#[cfg(target_os = "linux")]
fn landlock_abi() -> Result<i32, SandboxError> {
    // SAFETY: null query with VERSION flag is the documented ABI probe.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0_usize,
            1_u32,
        )
    };
    if result < 0 {
        Err(SandboxError::Setup(format!(
            "Landlock unavailable: {}",
            std::io::Error::last_os_error()
        )))
    } else {
        i32::try_from(result)
            .map_err(|_| SandboxError::Setup(format!("invalid Landlock ABI value {result}")))
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock(program: &Path, capabilities: &[Capability]) -> Result<(), SandboxError> {
    let abi = landlock_abi()?;
    if abi < 3 {
        return Err(SandboxError::Setup(format!(
            "Landlock ABI 3 or newer is required; found {abi}"
        )));
    }
    let mut handled = LL_EXECUTE
        | LL_WRITE_FILE
        | LL_READ_FILE
        | LL_READ_DIR
        | LL_REMOVE_DIR
        | LL_REMOVE_FILE
        | LL_MAKE_CHAR
        | LL_MAKE_DIR
        | LL_MAKE_REG
        | LL_MAKE_SOCK
        | LL_MAKE_FIFO
        | LL_MAKE_BLOCK
        | LL_MAKE_SYM
        | LL_REFER
        | LL_TRUNCATE;
    if abi >= 5 {
        handled |= LL_IOCTL_DEV;
    }
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    // SAFETY: attr is valid for the supplied size and flags are zero.
    let ruleset_raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0_u32,
        )
    };
    if ruleset_raw < 0 {
        return Err(SandboxError::Setup(format!(
            "create Landlock ruleset: {}",
            std::io::Error::last_os_error()
        )));
    }
    let ruleset = i32::try_from(ruleset_raw)
        .map_err(|_| SandboxError::Setup("invalid Landlock ruleset descriptor".into()))?;

    let read = LL_READ_FILE | LL_READ_DIR;
    for path in ["/usr", "/lib", "/lib64", "/proc"] {
        if Path::new(path).exists() {
            add_landlock_path(ruleset, Path::new(path), read)?;
        }
    }
    for path in [
        "/etc/ld.so.cache",
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ] {
        if Path::new(path).exists() {
            add_landlock_path(ruleset, Path::new(path), read | LL_WRITE_FILE)?;
        }
    }
    add_landlock_path(ruleset, Path::new("/tmp"), read | mutation_access())?;
    add_landlock_path(ruleset, program, read | LL_EXECUTE)?;
    add_dynamic_loaders(ruleset, read | LL_EXECUTE)?;

    for capability in capabilities {
        match capability {
            Capability::FsRead(pattern) => {
                add_landlock_path(ruleset, capability_root(pattern), read)?;
            }
            Capability::FsWrite(pattern) => {
                add_landlock_path(ruleset, capability_root(pattern), mutation_access())?;
            }
            Capability::ProcSpawn(executable) => {
                let path = resolve_executable(executable)?;
                add_landlock_path(ruleset, &path, read | LL_EXECUTE)?;
            }
            Capability::NetConnect(_)
            | Capability::CredentialRead(_)
            | Capability::ServiceInvoke(_) => {
                return Err(SandboxError::Setup(format!(
                    "unsupported capability reached sandbox init: {capability}"
                )))
            }
        }
    }

    // SAFETY: setting no_new_privs affects only this process and descendants.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
        close_fd(ruleset);
        return Err(SandboxError::Setup(format!(
            "set no_new_privs: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: ruleset is a valid Landlock ruleset fd.
    let result = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0_u32) };
    close_fd(ruleset);
    if result < 0 {
        return Err(SandboxError::Setup(format!(
            "enforce Landlock ruleset: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn capability_root(pattern: &str) -> &Path {
    Path::new(
        pattern
            .strip_suffix("/**")
            .or_else(|| pattern.strip_suffix("/*"))
            .unwrap_or(pattern),
    )
}

#[cfg(target_os = "linux")]
const fn mutation_access() -> u64 {
    LL_WRITE_FILE
        | LL_REMOVE_DIR
        | LL_REMOVE_FILE
        | LL_MAKE_DIR
        | LL_MAKE_REG
        | LL_MAKE_SOCK
        | LL_MAKE_FIFO
        | LL_MAKE_SYM
        | LL_REFER
        | LL_TRUNCATE
}

#[cfg(target_os = "linux")]
fn add_dynamic_loaders(ruleset: i32, access: u64) -> Result<(), SandboxError> {
    for loader in [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    ] {
        if Path::new(loader).exists() {
            add_landlock_path(ruleset, Path::new(loader), access)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn add_landlock_path(ruleset: i32, path: &Path, access: u64) -> Result<(), SandboxError> {
    use std::os::unix::ffi::OsStrExt;

    let resolved = std::fs::canonicalize(path).map_err(|error| {
        SandboxError::Setup(format!("resolve Landlock path {}: {error}", path.display()))
    })?;
    let metadata = std::fs::metadata(&resolved).map_err(|error| {
        SandboxError::Setup(format!(
            "inspect Landlock path {}: {error}",
            resolved.display()
        ))
    })?;
    let access = if metadata.is_dir() {
        access
    } else {
        access & (LL_EXECUTE | LL_WRITE_FILE | LL_READ_FILE | LL_TRUNCATE | LL_IOCTL_DEV)
    };
    let path = std::ffi::CString::new(resolved.as_os_str().as_bytes())
        .map_err(|_| SandboxError::Setup("Landlock path contains a NUL byte".into()))?;
    // SAFETY: path is a valid C string and flags request a path-only descriptor.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(SandboxError::Setup(format!(
            "open Landlock path: {}",
            std::io::Error::last_os_error()
        )));
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    // SAFETY: rule contains a live O_PATH fd and valid access mask.
    let result =
        unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset, 1_u32, &rule, 0_u32) };
    close_fd(fd);
    if result < 0 {
        return Err(SandboxError::Setup(format!(
            "add Landlock path rule for {}: {}",
            resolved.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn close_fd(fd: i32) {
    // SAFETY: fd is owned by this function's caller and no longer used.
    unsafe {
        libc::close(fd);
    }
}

#[cfg(target_os = "linux")]
fn apply_seccomp() -> Result<(), SandboxError> {
    const BPF_LOAD_ABS: u16 = 0x20;
    const BPF_JUMP_EQ: u16 = 0x15;
    const BPF_RETURN: u16 = 0x06;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(SandboxError::Setup(
        "seccomp profile supports only x86_64 and aarch64".into(),
    ));

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let statement = |code, k| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |k, jt, jf| libc::sock_filter {
            code: BPF_JUMP_EQ,
            jt,
            jf,
            k,
        };
        let mut filters = vec![
            statement(BPF_LOAD_ABS, 4),
            jump(AUDIT_ARCH, 1, 0),
            statement(BPF_RETURN, RET_KILL_PROCESS),
            statement(BPF_LOAD_ABS, 0),
        ];
        for syscall in denied_syscalls() {
            let syscall = u32::try_from(syscall)
                .map_err(|_| SandboxError::Setup("invalid syscall number".into()))?;
            filters.push(jump(syscall, 0, 1));
            filters.push(statement(
                BPF_RETURN,
                RET_ERRNO | u32::try_from(libc::EPERM).unwrap(),
            ));
        }
        filters.push(statement(BPF_RETURN, RET_ALLOW));
        let mut program = libc::sock_fprog {
            len: u16::try_from(filters.len())
                .map_err(|_| SandboxError::Setup("seccomp filter is too large".into()))?,
            filter: filters.as_mut_ptr(),
        };
        // SAFETY: program references filters for the duration of prctl; the kernel copies it.
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &raw mut program) } == -1 {
            return Err(SandboxError::Setup(format!(
                "install seccomp filter: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn denied_syscalls() -> Vec<libc::c_long> {
    vec![
        // Networking is denied even when the host prevents Bubblewrap from
        // constructing the defense-in-depth network namespace.
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_shutdown,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_kexec_load,
        libc::SYS_open_by_handle_at,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_setsid,
        libc::SYS_setpgid,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
    ]
}

#[cfg(test)]
mod tests {
    use aghv_core::CapabilityKind;

    use super::*;

    #[test]
    fn non_linux_reports_unavailable() {
        #[cfg(not(target_os = "linux"))]
        assert!(!LinuxSandbox::platform_support().available);
    }

    #[test]
    fn support_failure_is_actionable() {
        let support = BackendSupport {
            backend: "test".into(),
            security_level: SecurityLevel::Unavailable,
            available: false,
            unsupported_capabilities: vec![CapabilityKind::NetConnect],
            unsupported_limits: vec!["disk".into()],
            plan_rejections: vec!["bad workspace".into()],
            notes: vec!["missing kernel feature".into()],
        };
        let message = format_support_failure(&support);
        assert!(message.contains("net.connect"));
        assert!(message.contains("disk"));
        assert!(message.contains("bad workspace"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seccomp_denies_network_creation_and_io() {
        let denied = denied_syscalls();
        for syscall in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_shutdown,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
        ] {
            assert!(
                denied.contains(&syscall),
                "syscall {syscall} must be denied"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn rejects_capability_roots_that_follow_symlinks_outside_workspace() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("aghv-scope-test-{}", std::process::id()));
        let workspace = base.join("workspace");
        let outside = base.join("outside");
        let _ignored = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, workspace.join("escape")).unwrap();
        assert!(validate_workspace_scope(&workspace, "/workspace/escape/**").is_err());
        let _ignored = std::fs::remove_dir_all(base);
    }
}
