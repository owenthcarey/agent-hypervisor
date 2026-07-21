use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use aghv_core::TaskId;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{ApprovalDecision, ApprovalEnvelope, ControlError, CONTROL_SCHEMA_VERSION};

const KEY_BYTES: usize = 32;
const HMAC_BLOCK_BYTES: usize = 64;
const MAX_APPROVAL_SECONDS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone)]
pub struct LocalApprovalAuthority {
    key: [u8; KEY_BYTES],
    authority: String,
}

impl LocalApprovalAuthority {
    pub(crate) fn open(root: &Path) -> Result<Self, ControlError> {
        let path = root.join("approval.key");
        let key = if path.exists() {
            read_key(&path)?
        } else {
            create_key(&path)?
        };
        let fingerprint = hex_encode(&Sha256::digest(key));
        Ok(Self {
            key,
            authority: format!("local-hmac-sha256:v1:{}", &fingerprint[..16]),
        })
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub fn resolve(
        &self,
        task_id: TaskId,
        request_digest: &str,
        decision: ApprovalDecision,
        approver: &str,
        reason: &str,
        valid_for: TimeDelta,
    ) -> Result<ApprovalEnvelope, ControlError> {
        if approver.trim().is_empty() {
            return Err(ControlError::InvalidApproval(
                "approver must not be empty".into(),
            ));
        }
        if reason.trim().is_empty() {
            return Err(ControlError::InvalidApproval(
                "approval reason must not be empty".into(),
            ));
        }
        if valid_for <= TimeDelta::zero() || valid_for > TimeDelta::seconds(MAX_APPROVAL_SECONDS) {
            return Err(ControlError::InvalidApproval(format!(
                "approval validity must be between 1 and {MAX_APPROVAL_SECONDS} seconds"
            )));
        }
        let resolved_at = Utc::now();
        let mut envelope = ApprovalEnvelope {
            schema_version: CONTROL_SCHEMA_VERSION,
            approval_id: Uuid::new_v4().to_string(),
            task_id,
            request_digest: request_digest.to_owned(),
            decision,
            approver: approver.trim().to_owned(),
            reason: reason.trim().to_owned(),
            resolved_at,
            expires_at: resolved_at + valid_for,
            authority: self.authority.clone(),
            nonce: Uuid::new_v4().to_string(),
            signature: String::new(),
        };
        envelope.signature = hex_encode(&hmac_sha256(&self.key, &approval_material(&envelope)?));
        Ok(envelope)
    }

    pub fn verify(&self, envelope: &ApprovalEnvelope) -> Result<(), ControlError> {
        if !matches!(envelope.schema_version, 1 | 2 | CONTROL_SCHEMA_VERSION) {
            return Err(ControlError::UnsupportedSchema(envelope.schema_version));
        }
        if envelope.authority != self.authority {
            return Err(ControlError::InvalidApproval(
                "approval was issued by a different local authority".into(),
            ));
        }
        let supplied = hex_decode_32(&envelope.signature).ok_or_else(|| {
            ControlError::InvalidApproval("approval signature is not valid SHA-256 hex".into())
        })?;
        let expected = hmac_sha256(&self.key, &approval_material(envelope)?);
        if !constant_time_eq(&supplied, &expected) {
            return Err(ControlError::InvalidApproval(
                "approval signature does not match its contents".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct ApprovalMaterial<'a> {
    schema_version: u32,
    approval_id: &'a str,
    task_id: TaskId,
    request_digest: &'a str,
    decision: ApprovalDecision,
    approver: &'a str,
    reason: &'a str,
    resolved_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    authority: &'a str,
    nonce: &'a str,
}

fn approval_material(envelope: &ApprovalEnvelope) -> Result<Vec<u8>, ControlError> {
    Ok(serde_json::to_vec(&ApprovalMaterial {
        schema_version: envelope.schema_version,
        approval_id: &envelope.approval_id,
        task_id: envelope.task_id,
        request_digest: &envelope.request_digest,
        decision: envelope.decision,
        approver: &envelope.approver,
        reason: &envelope.reason,
        resolved_at: envelope.resolved_at,
        expires_at: envelope.expires_at,
        authority: &envelope.authority,
        nonce: &envelope.nonce,
    })?)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut normalized = [0_u8; HMAC_BLOCK_BYTES];
    if key.len() > HMAC_BLOCK_BYTES {
        normalized[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; HMAC_BLOCK_BYTES];
    let mut outer_pad = [0x5c_u8; HMAC_BLOCK_BYTES];
    for index in 0..HMAC_BLOCK_BYTES {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    outer.finalize().into()
}

fn create_key(path: &Path) -> Result<[u8; KEY_BYTES], ControlError> {
    let mut key = [0_u8; KEY_BYTES];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    configure_secure_open(&mut options);
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(hex_encode(&key).as_bytes())
                .map_err(|source| io_error(path, source))?;
            file.write_all(b"\n")
                .map_err(|source| io_error(path, source))?;
            file.sync_all().map_err(|source| io_error(path, source))?;
            secure_file(&file, path)?;
            sync_parent(path)?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_key(path),
        Err(source) => Err(io_error(path, source)),
    }
}

fn read_key(path: &Path) -> Result<[u8; KEY_BYTES], ControlError> {
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let mut file = options
        .open(path)
        .map_err(|source| io_error(path, source))?;
    secure_file(&file, path)?;
    let mut encoded = String::new();
    file.read_to_string(&mut encoded)
        .map_err(|source| io_error(path, source))?;
    hex_decode_32(encoded.trim()).ok_or_else(|| {
        ControlError::Integrity(format!(
            "approval authority key {} is malformed",
            path.display()
        ))
    })
}

#[cfg(unix)]
fn configure_secure_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_secure_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn configure_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn configure_no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn secure_file(file: &File, path: &Path) -> Result<(), ControlError> {
    use std::os::fd::AsRawFd;

    // SAFETY: the descriptor is live and the requested mode has only permission bits.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io_error(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn secure_file(_file: &File, _path: &Path) -> Result<(), ControlError> {
    Ok(())
}

fn sync_parent(path: &Path) -> Result<(), ControlError> {
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| io_error(parent, source))?;
    }
    Ok(())
}

fn io_error(path: &Path, source: std::io::Error) -> ControlError {
    ControlError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    )
}

fn hex_decode_32(encoded: &str) -> Option<[u8; 32]> {
    if encoded.len() != 64 {
        return None;
    }
    let mut output = [0_u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    fn temporary_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aghv-authority-{}-{name}-{}",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    #[test]
    fn approvals_detect_tampering_and_survive_reopen() {
        let root = temporary_root("round-trip");
        fs::create_dir_all(&root).unwrap();
        let authority = LocalApprovalAuthority::open(&root).unwrap();
        let mut approval = authority
            .resolve(
                TaskId::new(),
                &"a".repeat(64),
                ApprovalDecision::Approved,
                "operator",
                "reviewed",
                TimeDelta::minutes(5),
            )
            .unwrap();
        authority.verify(&approval).unwrap();
        LocalApprovalAuthority::open(&root)
            .unwrap()
            .verify(&approval)
            .unwrap();
        approval.reason = "changed".into();
        assert!(authority.verify(&approval).is_err());
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn version_two_approvals_remain_verifiable() {
        let root = temporary_root("version-two");
        fs::create_dir_all(&root).unwrap();
        let authority = LocalApprovalAuthority::open(&root).unwrap();
        let mut approval = authority
            .resolve(
                TaskId::new(),
                &"b".repeat(64),
                ApprovalDecision::Approved,
                "operator",
                "legacy approval",
                TimeDelta::minutes(5),
            )
            .unwrap();
        approval.schema_version = 2;
        approval.signature = hex_encode(&hmac_sha256(
            &authority.key,
            &approval_material(&approval).unwrap(),
        ));
        authority.verify(&approval).unwrap();
        let _ignored = fs::remove_dir_all(root);
    }

    #[test]
    fn hmac_matches_rfc_4231_test_case_one() {
        let key = [0x0b_u8; 20];
        assert_eq!(
            hex_encode(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
