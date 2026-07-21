# Agent Hypervisor

Agent Hypervisor is a fail-closed execution layer for autonomous AI agents. It
binds each task to a validated policy decision, exact capability set, resource
limits, canonical workspace, approval record, sandbox backend, and durable
tamper-evident audit trail.

## Status

The project now has an end-to-end local execution plane:

- Linux commands run in empty user, mount, PID, IPC, and UTS namespaces
  assembled by Bubblewrap. A network namespace is added when the host permits
  it, while seccomp denies networking syscalls on every secure run.
- An in-sandbox init applies Landlock filesystem/execute rules, rlimits,
  `no_new_privs`, and a seccomp denylist before executing the task.
- Admission produces a digest-bound `ExecutionPlan`; sandbox backends do not
  accept raw caller-controlled task specifications.
- Durable requests bind the backend class, minimum security level, and
  workspace mode in addition to the task, policy, and workspace.
- Tasks can be submitted, inspected, approved or rejected in another process,
  leased for exactly one execution, cancelled, and recovered after an executor
  crash. Persisted approvals authenticate the exact request and expiry.
- Every durable lifecycle mutation atomically records a stable audit-event ID
  and event payload in the task state. Delivery to the global JSONL chain is
  idempotent, so a crash on either side of an append can be reconciled without
  losing or duplicating the security event.
- Unsupported capabilities or hard limits reject the task before process
  creation.
- Policy decisions, approvals, backend selection, lifecycle transitions, and
  outcomes—including complete output byte counts and SHA-256 digests—are
  appended to a crash-durable hash-chained JSONL audit log.
- The old subprocess backend remains available only through both
  `--backend unsafe-local` and `--allow-unsafe`.
- On Unix, supervision kills remaining process-group descendants when the task
  leader exits. It also polls durable cancellation requests while maintaining
  a lease heartbeat.
- Captured artifacts have a task-bound manifest with independent byte counts
  and SHA-256 digests. Inspection and verification fail closed if an artifact
  is missing, replaced, truncated, or modified.
- Durable tasks run transactionally by default. An immutable, content-addressed
  base snapshot is materialized into staging and result files are captured as a
  second snapshot. Secure execution never mounts the source workspace; it can
  change only through an explicit, audited `task apply`.
- Deterministic changesets describe additions, removals, content and mode
  changes, type changes, and unambiguous renames. Apply and rollback are
  conflict-checked and use idempotent reconciliation to recover after a crash.
- On secure Linux, `--disk-write-mib` sizes the transactional workspace tmpfs,
  making the limit a kernel-enforced hard capacity that includes base files,
  filesystem metadata, and task output.

The secure local backend currently requires Linux, Bubblewrap, Landlock ABI 3
or newer, and a host policy that permits Bubblewrap to create unprivileged user
and mount namespaces. Network hostname allowlists, credential/service brokers,
cgroup-based resource accounting, and remote workers remain planned.

See [the security model](docs/security-model.md) for guarantees, limitations,
and the capability support matrix.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `aghv-core` | Validated capabilities, task specifications and lifecycle, resource limits. |
| `aghv-policy` | Detailed policy evaluation, approval traits, and versioned TOML policy loading. |
| `aghv-executor` | Digest-bound admission requests, approvals, and immutable execution plans. |
| `aghv-control` | Durable requests, authenticated approvals, task state, leases, cancellation, transaction recovery, and output artifacts. |
| `aghv-sandbox` | Robust process supervision, explicit unsafe backend, and hardened Linux backend. |
| `aghv-audit` | Typed hash-chain plus crash-durable JSONL storage and head checkpoints. |
| `aghv-snapshot` | Durable content-addressed snapshots, deterministic diffs, materialization, and conflict-checked reconciliation. |
| `aghv` | CLI orchestration, policy inspection, backend diagnostics, and audit inspection. |

## Quickstart

Rust 1.85 or newer is required. Secure execution on Debian/Ubuntu also needs
Bubblewrap:

```bash
sudo apt-get install bubblewrap
cargo build --workspace
cargo run -p aghv -- doctor
```

Evaluate a task without running it:

```bash
cargo run -p aghv -- check \
  --grant 'fs.read:/workspace/**' \
  -- head -n 1 /workspace/README.md
```

`check` also reports whether the selected backend can enforce the complete
capability and limit set.

Run it with the secure Linux backend. The audit trail defaults to
`$XDG_STATE_HOME/aghv/audit.jsonl` or
`$HOME/.local/state/aghv/audit.jsonl`:

```bash
cargo run -p aghv -- run \
  --workspace . \
  --grant 'fs.read:/workspace/**' \
  -- head -n 1 /workspace/README.md

cargo run -p aghv -- audit verify
cargo run -p aghv -- audit show
```

On macOS or another platform without the secure backend, trusted development
commands can use the explicitly unsafe compatibility path:

```bash
cargo run -p aghv -- run \
  --backend unsafe-local \
  --allow-unsafe \
  -- echo trusted-local-command
```

The unsafe backend still provides bounded concurrent output capture,
process-group timeouts, task lifecycle handling, and durable audits, but it
does not enforce capabilities or OS resource limits.

## Durable task workflow

The one-shot `run` command remains useful for direct execution. For a request
that must survive restarts or be approved by another process, use the durable
task commands. The control store defaults to `$XDG_STATE_HOME/aghv/control` or
`$HOME/.local/state/aghv/control`.

Submit an immutable request. Durable submissions use transactional workspace
mode by default:

```bash
cargo run -p aghv -- task submit \
  --workspace . \
  --grant 'fs.read:/workspace/**' \
  -- head -n 1 /workspace/README.md
```

The JSON result contains a stable task ID and request digest, initial lifecycle
state, policy evaluation, execution requirements, and backend support report.
Operate on that exact request later:

```bash
cargo run -p aghv -- task show <TASK_ID>
cargo run -p aghv -- task approve <TASK_ID> \
  --approver local-operator \
  --reason 'reviewed exact request' \
  --yes
cargo run -p aghv -- task execute <TASK_ID> --json
cargo run -p aghv -- task diff <TASK_ID>
cargo run -p aghv -- task apply <TASK_ID> --yes
cargo run -p aghv -- task verify <TASK_ID>
cargo run -p aghv -- task list
```

Execution captures a result snapshot even when the command exits nonzero, when
the backend can finish capture safely. Secure execution does not expose the
admitted source tree. `task apply` first verifies that the source still has the
base tree digest, durably records and delivers an apply-intent audit event, and
then reconciles individual paths. Review `task diff` before applying.

Use `task rollback <TASK_ID> --yes` to discard unapplied changes or restore the
base after an apply. `task replay <TASK_ID>` creates a new request from the
immutable base; add `--from-result` to continue from the captured result.
`task snapshots <TASK_ID>` lists the referenced base and any captured result;
`task snapshot <SNAPSHOT_ID>` verifies and displays one manifest. A replay
receives a new task ID, request digest, result snapshot ID, and audit history,
and requires a new approval when the source request did.

Apply and rollback are crash-resumable state machines. If an operation was
interrupted after its audited intent, the normal command refuses to guess;
inspect the workspace and resume with the same command plus `--recover --yes`.
Reconciliation is idempotent and completes the tree to the selected immutable
snapshot. External edits made before an apply, or after a completed apply but
before rollback, produce a digest conflict instead of being overwritten.

Secure transactional tasks may set a hard workspace capacity:

```bash
cargo run -p aghv -- task submit \
  --workspace . \
  --disk-write-mib 512 \
  --grant 'fs.write:/workspace/**' \
  -- sh -c 'printf result > /workspace/result.txt'
```

The capacity includes the materialized base, tmpfs metadata, and resulting
files; it measures occupied transactional storage, not cumulative write I/O.
Admission rejects a quota too small for the base. The unsafe-local backend can
exercise transactional semantics for trusted development commands but reports
the quota as unenforced. One-shot `run` and `--workspace-mode direct` retain
direct source-tree behavior and cannot use the secure disk limit.

`task execute --wait` waits for another process to approve or reject the task.
`task cancel` immediately cancels a waiting task or leaves a durable request
that the running supervisor observes. Captured stdout and stderr are stored as
mode-`0600` artifacts beside the task state; `--json` returns their paths and
digests instead of replaying them.

An unsafe-local request requires `--allow-unsafe` when submitted and again when
executed. It always enters `awaiting_approval`, even when capability policy
allows it, and its authenticated approval becomes part of the execution-plan
digest.

If an executor crashes while holding a lease, inspect the task and use
`task recover <TASK_ID> --yes`. On Unix, recovery first terminates the recorded
worker process group, then marks the task failed. It never silently retries
possibly non-idempotent work. Recovery of a started worker fails closed on
platforms where process-group liveness and cleanup are unavailable.

`task verify` first delivers any pending durable audit events idempotently,
then cross-checks the immutable request, revisioned state, authenticated
approval, audit event IDs and contents, chain record locations and hashes,
captured artifact manifests, snapshot blobs, result manifests, and the
recomputed changeset. Use `audit reconcile --state-dir <DIR>` to do the
same for every task after a process or machine crash. Merely losing access to
the audit destination never discards a transition: the task retains the event
as pending and execution fails closed until it can be delivered.

Machine-facing commands emit JSON on success. Stable error categories use exit
codes `10`–`12` for admission, `20`–`24` for durable control state, `30`–`31`
for sandbox selection or execution, and `40` for audit integrity or storage.
Command-line syntax errors continue to use Clap's exit code `2`.

## Policies

Policies are versioned TOML documents. Validate and use the included example:

```bash
cargo run -p aghv -- policy validate examples/policies/development.toml

cargo run -p aghv -- check \
  --policy examples/policies/development.toml \
  --grant 'fs.read:/workspace/**' \
  -- true
```

Rules are first-match-wins per requested capability. The most severe result
across a task wins: deny, then require approval, then allow. Policy patterns may
use `/workspace/**` for a filesystem subtree, `*.example.com` for hostname
suffixes, and one leading or trailing `*` for named resources. Filesystem
requests containing relative paths, `..`, embedded wildcards, whitespace, or
NUL bytes are rejected before policy evaluation.

The built-in development policy allows workspace reads and writes, escalates
network requests, and denies everything else. Approval does not make an
unsupported backend capability enforceable: approved hostname networking is
still rejected by the current secure backend.

The local approval authority protects persisted resolutions from modification
by sandboxed tasks that cannot access the control directory. It is not a
separate identity boundary against another unsandboxed process running as the
same operating-system user. Deployments requiring that boundary should put
approval issuance behind a separately authenticated service or account.

## Audit integrity

Each new JSONL record has a stable event ID and commits to its schema version,
sequence, timestamp, event ID, typed event, and previous record hash. Legacy
version-1 records remain verifiable. After every durable append, the chain head
and record count are atomically replaced in a companion `.head` checkpoint.
`aghv audit verify` checks record contents, ordering, unique event IDs, links,
and the checkpoint, including tail truncation relative to that checkpoint.

For durable tasks, the control store retains every expected event in per-task
order plus the global sequence and hash of its delivered audit record. Reconciliation retries an
event by its stable ID: an identical existing record is accepted, while reuse
of an ID for different contents is an integrity error. This closes the
state-then-audit and audit-then-state crash windows without requiring a shared
database transaction across the two files. Reconciliation may also advance a
stale checkpoint or discard an incomplete final JSON fragment, but only when
the anchored prefix is valid and every complete tail record exactly matches a
pending durable event.

Audit records include command arguments, limits, execution requirements,
approval reasons, and canonical workspace paths.
On Unix, Agent Hypervisor creates and maintains audit files with mode `0600`;
treat exported audit data as sensitive. Audit paths that resolve inside the
sandbox workspace are rejected so a task cannot rewrite its own evidence.
The same exclusion is enforced for the durable control store.

An attacker able to rewrite both the log and its checkpoint can replace both.
Export or externally anchor checkpoint files when the threat model includes a
fully compromised host.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI additionally installs Bubblewrap and requires the secure Linux integration
test, which proves the backend works on a restricted hosted runner, an admitted
workspace read succeeds, an undeclared `/etc/passwd` read cannot reach host
data, transactional writes do not touch the source, and a sized tmpfs stops a
task at its configured capacity.

## License

MIT OR Apache-2.0
