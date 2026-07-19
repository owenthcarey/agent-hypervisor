//! Hash-chained, append-only audit log.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::event::AuditEvent;

/// Hex-encoded SHA-256 of all zeroes, used as the chain's genesis hash.
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit chain broken at sequence {seq}: {detail}")]
    ChainBroken { seq: u64, detail: String },

    #[error("failed to serialize audit event: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// One entry in the audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub event: AuditEvent,
    /// Hash of the previous record (genesis hash for the first record).
    pub prev_hash: String,
    /// SHA-256 over (seq, timestamp, event JSON, `prev_hash`).
    pub hash: String,
}

impl AuditRecord {
    fn compute_hash(
        seq: u64,
        timestamp: &DateTime<Utc>,
        event: &AuditEvent,
        prev_hash: &str,
    ) -> Result<String, AuditError> {
        let mut hasher = Sha256::new();
        hasher.update(seq.to_be_bytes());
        hasher.update(timestamp.to_rfc3339().as_bytes());
        hasher.update(serde_json::to_vec(event)?);
        hasher.update(prev_hash.as_bytes());
        Ok(hex_encode(&hasher.finalize()))
    }
}

/// An in-memory, append-only audit chain.
///
/// Durable storage (e.g. an append-only file or external transparency log)
/// is layered on top by persisting the serialized records; `verify` works on
/// any faithfully restored sequence.
#[derive(Debug, Default)]
pub struct AuditLog {
    records: Vec<AuditRecord>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild a log from previously persisted records, verifying the chain.
    pub fn from_records(records: Vec<AuditRecord>) -> Result<Self, AuditError> {
        let log = Self { records };
        log.verify()?;
        Ok(log)
    }

    /// Append an event, linking it to the current chain head.
    // The `expect` on `last()` cannot fire: the record is pushed immediately
    // before it.
    #[allow(clippy::missing_panics_doc)]
    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        let seq = self.records.len() as u64;
        let timestamp = Utc::now();
        let prev_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |r| r.hash.clone());
        let hash = AuditRecord::compute_hash(seq, &timestamp, &event, &prev_hash)?;

        self.records.push(AuditRecord {
            seq,
            timestamp,
            event,
            prev_hash,
            hash,
        });
        Ok(self.records.last().expect("just pushed"))
    }

    /// Verify the integrity of the entire chain.
    pub fn verify(&self) -> Result<(), AuditError> {
        let mut expected_prev = GENESIS_HASH.to_owned();
        for (i, record) in self.records.iter().enumerate() {
            if record.seq != i as u64 {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: format!("expected sequence {i}"),
                });
            }
            if record.prev_hash != expected_prev {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: "prev_hash does not match previous record".into(),
                });
            }
            let recomputed = AuditRecord::compute_hash(
                record.seq,
                &record.timestamp,
                &record.event,
                &record.prev_hash,
            )?;
            if recomputed != record.hash {
                return Err(AuditError::ChainBroken {
                    seq: record.seq,
                    detail: "record hash does not match contents".into(),
                });
            }
            expected_prev.clone_from(&record.hash);
        }
        Ok(())
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use aghv_core::TaskId;

    use super::*;

    fn sample_event() -> AuditEvent {
        AuditEvent::TaskSubmitted {
            task_id: TaskId::new(),
            description: "test".into(),
        }
    }

    #[test]
    fn empty_log_verifies() {
        AuditLog::new().verify().unwrap();
    }

    #[test]
    fn appended_records_chain_and_verify() {
        let mut log = AuditLog::new();
        for _ in 0..5 {
            log.append(sample_event()).unwrap();
        }
        assert_eq!(log.len(), 5);
        log.verify().unwrap();
        assert_eq!(log.records()[0].prev_hash, GENESIS_HASH);
        assert_eq!(log.records()[1].prev_hash, log.records()[0].hash);
    }

    #[test]
    fn tampering_with_event_is_detected() {
        let mut log = AuditLog::new();
        log.append(sample_event()).unwrap();
        log.append(sample_event()).unwrap();

        log.records[0].event = AuditEvent::TaskSubmitted {
            task_id: TaskId::new(),
            description: "forged".into(),
        };
        assert!(log.verify().is_err());
    }

    #[test]
    fn deleting_a_record_is_detected() {
        let mut log = AuditLog::new();
        for _ in 0..3 {
            log.append(sample_event()).unwrap();
        }
        log.records.remove(1);
        assert!(log.verify().is_err());
    }

    #[test]
    fn from_records_round_trip() {
        let mut log = AuditLog::new();
        log.append(sample_event()).unwrap();
        let restored = AuditLog::from_records(log.records().to_vec()).unwrap();
        assert_eq!(restored.len(), 1);
    }
}
