//! Per-run audit commitment. The salt is sensitive metadata, never SQL text.
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct AuditDigestSalt([u8; 32]);

impl Default for AuditDigestSalt {
    fn default() -> Self {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Self(bytes)
    }
}
impl std::fmt::Debug for AuditDigestSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditDigestSalt(<redacted>)")
    }
}
impl AuditDigestSalt {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn digest(&self, wire: &[u8]) -> String {
        let mut hash = Sha256::new();
        hash.update(self.0);
        hash.update(wire);
        format!("{:x}", hash.finalize())
    }
    pub fn sql(&self, sql: &str) -> String {
        self.digest(sql.trim().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dictionary_without_salt_fails_and_runs_differ() {
        let a = AuditDigestSalt::default();
        let b = AuditDigestSalt::default();
        let target = a.sql("SELECT 4711");
        assert_ne!(target, b.sql("SELECT 4711"));
        for n in 0..10000 {
            assert_ne!(
                target,
                format!("{:x}", Sha256::digest(format!("SELECT {n}")))
            );
        }
        assert_eq!(target, a.digest(b"SELECT 4711"));
        assert!(!format!("{a:?}").contains(&a.hex()));
        println!("R1 unsalted_dictionary=10000 recovered=false cross_run_equal=false");
    }
}
