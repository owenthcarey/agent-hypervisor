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
- Unsupported capabilities or hard limits reject the task before process
  creation.
- Policy decisions, approvals, backend selection, lifecycle transitions, and
  outcomes—including complete output byte counts and SHA-256 digests—are
  appended to a crash-durable hash-chained JSONL audit log.
- The old subprocess backend remains available only through both
  `--backend unsafe-local` and `--allow-unsafe`.

The secure local backend currently requires Linux, Bubblewrap, Landlock ABI 3
or newer, and a host policy that permits Bubblewrap to create unprivileged user
and mount namespaces. Network hostname allowlists, credential/service brokers,
quota-backed workspaces, durable snapshots, and remote workers remain planned.

See [the security model](docs/security-model.md) for guarantees, limitations,
and the capability support matrix.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `aghv-core` | Validated capabilities, task specifications and lifecycle, resource limits. |
| `aghv-policy` | Detailed policy evaluation, approval traits, and versioned TOML policy loading. |
| `aghv-executor` | Digest-bound admission requests, approvals, and immutable execution plans. |
| `aghv-sandbox` | Robust process supervision, explicit unsafe backend, and hardened Linux backend. |
| `aghv-audit` | Typed hash-chain plus crash-durable JSONL storage and head checkpoints. |
| `aghv-snapshot` | Snapshot domain and in-memory prototype; durable capture/restore is not implemented yet. |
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

## Audit integrity

Each JSONL record commits to its sequence, timestamp, typed event, and previous
record hash. After every durable append, the chain head and record count are
atomically replaced in a companion `.head` checkpoint. `aghv audit verify`
checks record contents, ordering, links, and the checkpoint, including tail
truncation relative to that checkpoint.

Audit records include command arguments, limits, and canonical workspace paths.
On Unix, Agent Hypervisor creates and maintains audit files with mode `0600`;
treat exported audit data as sensitive. Audit paths that resolve inside the
sandbox workspace are rejected so a task cannot rewrite its own evidence.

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
workspace read succeeds, and an undeclared `/etc/passwd` read cannot reach host
data.

## License

MIT OR Apache-2.0
