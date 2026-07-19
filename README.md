# Agent Hypervisor

Agent Hypervisor is a secure execution layer for autonomous AI agents that mediates access to files, networks, credentials, processes, and external services. It runs each task in an isolated, capability-based environment with explicit permissions, resource limits, approval gates, tamper-evident audit logs, and support for snapshots, rollback, and replay. By making agent behavior observable, controllable, and verifiable across local machines, CI systems, and cloud workers, Agent Hypervisor provides a trustworthy foundation for software that acts on users' behalf.

## Status

Early scaffold. The core domain model, policy engine, audit chain, and a local
subprocess sandbox backend are in place; OS-level confinement, durable
storage, and remote backends are not yet implemented.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `aghv-core` | Shared domain types: capabilities, capability sets, task specs and lifecycle, resource limits. No I/O. |
| `aghv-policy` | Policy engine that admits, escalates, or denies tasks based on their requested capabilities; approval-gate trait. |
| `aghv-sandbox` | `Sandbox` execution trait plus a local subprocess backend (reference implementation, no OS-level confinement yet). |
| `aghv-audit` | Hash-chained, tamper-evident audit log of task submissions, policy decisions, approvals, and outcomes. |
| `aghv-snapshot` | Snapshot store trait for rollback/replay, with an in-memory implementation. |
| `aghv` | The `aghv` binary that wires everything together. |

## Quickstart

```bash
cargo build --workspace
cargo test --workspace

# Dry-run a task against the built-in dev policy
cargo run -p aghv -- check --grant 'fs.read:/workspace/*' -- cat /workspace/notes.txt

# Run a task (network capability escalates to an approval gate)
cargo run -p aghv -- run --auto-approve --grant 'net.connect:*.github.com' -- echo fetch
```

Capabilities are deny-by-default and use `kind:pattern` syntax with an
optional leading or trailing `*` glob: `fs.read`, `fs.write`, `net.connect`,
`proc.spawn`, `credential.read`, `service.invoke`.

The built-in development policy allows workspace file access, requires
approval for any network access, and denies everything else. Loadable policy
files are planned.

## Design overview

1. An agent (or the CLI) submits a `TaskSpec`: a command, a requested
   `CapabilitySet`, and `ResourceLimits`.
2. The `PolicyEngine` evaluates every requested capability against an ordered
   rule set; the most severe outcome wins (deny > require-approval > allow).
3. Escalated tasks block on an `ApprovalGate` until a human (or configured
   policy) resolves them.
4. Admitted tasks execute in a `Sandbox` backend that enforces the granted
   capabilities and resource limits.
5. Every step is appended to a hash-chained `AuditLog`; any tampering with or
   deletion of records is detectable via chain verification.
6. `SnapshotStore` captures task-mutable state so runs can be rolled back or
   replayed.

## Development

Requires Rust 1.85 or newer.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs the same three checks on every push and pull request.

## License

MIT OR Apache-2.0
