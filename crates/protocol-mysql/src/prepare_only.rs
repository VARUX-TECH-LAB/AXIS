//! Faz 6.3B: PrepareOnly capability for COM_STMT_PREPARE.
//!
//! A PREPARE asks the server to parse and register a statement; it executes no
//! SQL. Its permit is therefore a separate, protocol-owned category and never an
//! `ExecutionPermit`: it carries no policy decision, cannot authorize an
//! EXECUTE, and only owns the exact PREPARE frame it was admitted for. Every
//! COM_STMT_EXECUTE is evaluated afresh and mints its own `ExecutionPermit`.
//! Minting is not proof of forwarding or of server-side preparation.

use std::io;

use axis_policy::gate::PermitSession;
use sha2::{Digest, Sha256};

use crate::com_query::Decision;
use crate::prepared_enforce::PrepareDecision;

const COM_STMT_PREPARE: u8 = 0x16;

/// Proof that `admit_prepare` admitted one exact PREPARE frame.
/// No Clone, Copy, Default or public constructor: only `admit` creates it.
#[derive(Debug)]
#[must_use]
pub(crate) struct PrepareAdmission {
    wire_hash: [u8; 32],
    digest: [u8; 32],
}

impl PrepareAdmission {
    /// Seals an admitted decision to the frame bytes it was computed from.
    /// A blocked decision or a frame that is not COM_STMT_PREPARE is refused.
    pub(crate) fn admit(decision: &PrepareDecision, frame: &[u8]) -> io::Result<Self> {
        if decision.decision != Decision::Allow {
            return Err(denied("prepare was not admitted"));
        }
        if frame.get(4) != Some(&COM_STMT_PREPARE) {
            return Err(denied(
                "prepare admission requires a COM_STMT_PREPARE frame",
            ));
        }
        let wire_hash: [u8; 32] = Sha256::digest(frame).into();
        let mut hash = Sha256::new();
        hash.update(b"axis-mysql-prepare-only-v1\0");
        hash.update(wire_hash);
        hash.update(decision.reason_code.as_bytes());
        hash.update([0]);
        hash.update(decision.category.as_str().as_bytes());
        hash.update([0]);
        hash.update(decision.sql.as_bytes());
        Ok(Self {
            wire_hash,
            digest: hash.finalize().into(),
        })
    }
}

/// Single-use capability to forward one admitted PREPARE frame.
#[derive(Debug)]
#[must_use]
pub struct PrepareOnlyPermit {
    bytes: Vec<u8>,
    session_id: String,
    seq: u64,
    admission_digest: [u8; 32],
}

impl PrepareOnlyPermit {
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }
    /// Digest of the admission, recorded in the permit audit event.
    pub(crate) fn admission_digest(&self) -> &[u8; 32] {
        &self.admission_digest
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Consumes the admission. The bytes must be the exact admitted frame; a
/// failed mint does not advance the session's sequence.
pub(crate) fn mint_prepare_only(
    admission: PrepareAdmission,
    bytes: Vec<u8>,
    permits: &mut PermitSession,
) -> io::Result<PrepareOnlyPermit> {
    let wire_hash: [u8; 32] = Sha256::digest(&bytes).into();
    if wire_hash != admission.wire_hash {
        return Err(denied("prepare permit bytes differ from admitted frame"));
    }
    let seq = permits
        .reserve_sequence()
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(PrepareOnlyPermit {
        bytes,
        session_id: permits.session_id().to_owned(),
        seq,
        admission_digest: admission.digest,
    })
}

fn denied(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepared_enforce::admit_prepare;
    use crate::session::MySqlSessionState;
    use axis_policy::gate::PermitEpochs;

    fn frame(sql: &str) -> Vec<u8> {
        let mut payload = vec![COM_STMT_PREPARE];
        payload.extend_from_slice(sql.as_bytes());
        let len = payload.len();
        let mut bytes = vec![len as u8, (len >> 8) as u8, (len >> 16) as u8, 0];
        bytes.extend_from_slice(&payload);
        bytes
    }

    fn permits() -> PermitSession {
        PermitSession::new(
            "s1",
            PermitEpochs {
                policy: 1,
                session_state: 1,
            },
        )
    }

    fn admitted(sql: &str) -> (PrepareDecision, Vec<u8>) {
        let bytes = frame(sql);
        let decision = admit_prepare(&bytes[4..], &MySqlSessionState::default(), "testdb").unwrap();
        (decision, bytes)
    }

    #[test]
    fn write_prepare_mints_prepare_only_for_exact_frame() {
        let (decision, bytes) = admitted("INSERT INTO t VALUES (?, ?)");
        assert_eq!(decision.decision, Decision::Allow);
        let admission = PrepareAdmission::admit(&decision, &bytes).unwrap();
        let mut session = permits();
        let permit = mint_prepare_only(admission, bytes.clone(), &mut session).unwrap();
        assert_eq!(permit.seq(), 1);
        assert_eq!(permit.session_id(), "s1");
        assert_eq!(permit.into_bytes(), bytes);
    }

    #[test]
    fn blocked_prepare_cannot_be_admitted() {
        let (decision, bytes) = admitted("SELECT * FROM t INTO OUTFILE '/tmp/x'");
        assert_eq!(decision.decision, Decision::Block);
        assert!(PrepareAdmission::admit(&decision, &bytes).is_err());
    }

    #[test]
    fn non_prepare_frame_cannot_be_admitted() {
        let (decision, mut bytes) = admitted("SELECT ?");
        bytes[4] = 0x17;
        assert!(PrepareAdmission::admit(&decision, &bytes).is_err());
    }

    #[test]
    fn swapped_bytes_fail_without_consuming_sequence() {
        let (decision, bytes) = admitted("UPDATE t SET x = ? WHERE id = ?");
        let admission = PrepareAdmission::admit(&decision, &bytes).unwrap();
        let mut session = permits();
        let swapped = frame("DELETE FROM t");
        assert!(mint_prepare_only(admission, swapped, &mut session).is_err());
        assert_eq!(session.reserve_sequence().unwrap(), 1);
    }
}
