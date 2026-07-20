# Security model

## Security objective

For every supported capability and resource limit, Agent Hypervisor either
constructs a kernel-enforced execution plan or refuses to start the command.
Backend availability, capability support, and limit support are part of
admission and are recorded before the task enters `running`.

The primary local threat is an untrusted task running with the invoking user's
normal privileges and attempting to read or modify host data, contact external
systems, start unapproved executables, exhaust resources, or escape its process
tree.

The following are outside the current local threat model:

- A compromised kernel, Bubblewrap binary, Agent Hypervisor binary, or root
  account.
- Confidentiality of immutable operating-system runtime files mounted from
  `/usr` and the dynamic-loader cache.
- Replacement of both an audit log and its unanchored checkpoint by an attacker
  with host filesystem write access.
- Side channels, kernel denial-of-service bugs, and hardware attacks.

## Admission boundary

`PreparedAdmission` validates task inputs and policy data, canonicalizes the
host workspace, evaluates every requested capability, and hashes the task,
policy, and workspace into a request digest. An approval contains that digest,
so changing any bound input invalidates the approval. Approval records expire
after 15 minutes and their expiry is included in both the plan and audit trail.

Successful admission produces an immutable `ExecutionPlan`. The sandbox trait
accepts only this plan. Every backend returns a support report; any unsupported
capability or configured hard limit causes rejection before spawn.

The durable audit path is canonicalized before execution and must be outside
the canonical workspace. Audit files are held under an exclusive writer lock
and mode `0600` on Unix, preventing the sandboxed task from reaching its own
evidence through an admitted workspace mount.

## Linux boundary

The `linux-landlock` backend uses several complementary controls:

1. Bubblewrap constructs fresh user, mount, PID, IPC, and UTS namespaces, plus
   a network namespace when the host permits loopback setup. The root starts
   empty; only runtime files, synthetic `/proc` and `/dev`, a tmpfs `/tmp`, the
   init helper, and an optional workspace bind are exposed.
2. The workspace is mounted read-only unless a filesystem-write capability is
   admitted.
3. The init helper resolves the entrypoint, applies CPU, address-space, and
   process-count rlimits, installs a Landlock ruleset, installs `no_new_privs`
   and a seccomp denylist that blocks socket creation and network I/O, then
   calls `exec`.
4. Landlock grants runtime files read access but execute access only to the task
   entrypoint, known dynamic loaders, and exact `proc.spawn` grants.
5. The parent drains stdout and stderr concurrently into a shared byte budget.
   On wall-time expiry it kills the entire session process group and waits for
   all pipes to close.

Backend discovery executes a minimal Bubblewrap probe. If host policy blocks
the required user or mount namespace, the backend reports itself unavailable
and admission refuses to spawn a task.

The task entrypoint is always executable. An exact `proc.spawn` capability
expands the set of executable files available to it and its descendants.
Wildcard executable capabilities are rejected by this backend.

## Support matrix

| Capability or limit | Secure Linux backend | Unsafe local backend |
| --- | --- | --- |
| `fs.read:/workspace/...` | Landlock + read-only bind | Not enforced |
| `fs.write:/workspace/...` | Landlock + writable bind | Not enforced |
| Exact `proc.spawn` | Landlock execute rule | Not enforced |
| Wildcard `proc.spawn` | Rejected before spawn | Not enforced |
| `net.connect` | Rejected; seccomp denies networking syscalls, with an additional network namespace when available | Not enforced |
| `credential.read` | Rejected; broker not implemented | Not enforced |
| `service.invoke` | Rejected; broker not implemented | Not enforced |
| Wall time | Parent process-group kill | Parent process-group kill |
| CPU time per process | `RLIMIT_CPU` | Not enforced |
| Memory | Conservative address-space ceiling | Not enforced |
| Process count | PID namespace + `RLIMIT_NPROC` | Not enforced |
| Captured output | Concurrent shared byte budget | Concurrent shared byte budget |
| Total disk writes | Rejected; quota backend not implemented | Not enforced |
| Network egress bytes | Trivially zero because networking is disabled | Not enforced |

## Known limitations and next steps

Hostname-specific networking needs an egress broker in a disconnected network
namespace; Landlock network rules alone are port-based. Some hosts, including
restricted CI runners, permit Bubblewrap's filesystem namespaces but deny its
loopback setup. The backend detects that case and relies on its mandatory
seccomp network denylist, so the network namespace is defense-in-depth rather
than an availability requirement. Credentials and service invocations similarly
need narrow host-side brokers rather than environment variables or broadly
mounted sockets.

The memory ceiling uses address space, which is stricter than a resident-memory
ceiling. A delegated cgroup v2 controller should eventually provide more useful
memory and process accounting. Total disk writes require a quota-backed or
brokered workspace. All three stay fail-closed until their enforcement is
implemented.

Landlock protects file-content and directory-enumeration operations but does
not currently hide all metadata obtainable for an already-known pathname (for
example, every kernel ABI does not mediate every `stat`-family operation). The
mount namespace remains the outer boundary that prevents resolving arbitrary
host paths.

The snapshot crate remains a prototype and is not part of the current security
boundary. A future transactional workspace should capture pre-run state, run in
a quota-backed staging layer, compute a diff, and require explicit apply or
rollback.
