//! Tamper-evident audit logging for Agent Hypervisor.
//!
//! Every security-relevant event (task admission, capability use, approval
//! resolution, execution outcome) is appended to an [`AuditLog`] as a
//! hash-chained [`AuditRecord`]: each record commits to the hash of its
//! predecessor. Durable logs pair the chain with a head checkpoint so
//! modification, interior deletion, and tail truncation are detectable
//! relative to a preserved checkpoint.

pub mod event;
pub mod log;

pub use event::AuditEvent;
pub use log::{
    append_file, append_file_many, verify_file, AuditError, AuditLog, AuditRecord, FileAuditLog,
};
