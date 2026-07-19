//! Tamper-evident audit logging for Agent Hypervisor.
//!
//! Every security-relevant event (task admission, capability use, approval
//! resolution, execution outcome) is appended to an [`AuditLog`] as a
//! hash-chained [`AuditRecord`]: each record commits to the hash of its
//! predecessor, so any modification or deletion inside the chain is
//! detectable via [`AuditLog::verify`].

pub mod event;
pub mod log;

pub use event::AuditEvent;
pub use log::{AuditError, AuditLog, AuditRecord};
