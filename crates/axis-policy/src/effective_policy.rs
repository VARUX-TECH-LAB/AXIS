use sha2::{Digest, Sha256};

// Version bump rule:
// - BUMP the shared engine version for shared evaluator semantics, rule
//   priority/matching, decision-input serde representation, or axis-contract
//   meaning changes that affect more than one protocol.
// - BUMP only the affected protocol's invariant version for its classifier
//   outputs, protocol-specific target/effect interpretation, invariants or
//   hard-deny behavior. These changes do not also bump the shared version.
// - An additive target variant emitted solely by one adapter, with existing
//   variants and other protocols' serialization unchanged, is protocol-specific.
// - DO NOT BUMP merely because a new protocol adapter is connected, provided
//   already-connected protocols retain byte-for-byte decision semantics.
// - DO NOT BUMP for file/module moves, renames, comments, formatting, tests,
//   documentation, output-equivalent performance work, or behavior-equivalent
//   dependency updates.

pub use axis_contract::IR_VERSION;

const PG_IR_VERSION: &str = "1";

/// Manually bumped only under the rule above.
pub const AXIS_DECISION_ENGINE_VERSION: &str = "axis-decision-engine/1";

/// Manually bumped when PostgreSQL invariant or hard-deny behavior changes.
/// /5: Phase 8B-2 moved the authoritative PostgreSQL decision to Execute and
/// closed the same-Sync RESET ALL search_path window, so decisions taken from
/// a stale session path or a stale Bind admission changed. Both are
/// tightenings; no decision became more permissive.
pub const AXIS_PG_INVARIANT_VERSION: &str = "protocol-pg-invariants/5";

/// Manually bumped when MySQL invariant or hard-deny behavior changes.
/// /11: added the parse-state hard deny. A sql_mode write that enables a flag
/// changing how the server tokenizes or parses SQL (NO_BACKSLASH_ESCAPES,
/// ANSI_QUOTES, ANSI, PIPES_AS_CONCAT, HIGH_NOT_PRECEDENCE, IGNORE_SPACE), an
/// unresolvable mode value or a global-scope write is now BLOCKed
/// independently of policy, and the tap refuses a session whose inherited
/// server default is not provable parse-neutral. Statements that previously
/// reached ALLOW as session control no longer do; nothing became more
/// permissive.
pub const AXIS_MYSQL_INVARIANT_VERSION: &str = "protocol-mysql-invariants/11";

const DOMAIN: &[u8] = b"axis-effective-policy-id-v1";

/// Computes SHA-256 over a domain-separated, length-prefixed byte sequence.
/// Invariant identities are sorted by UTF-8 byte order before hashing, so the
/// result never depends on HashMap/HashSet iteration order.
pub fn compute_effective_policy_id(
    policy_bundle_hash: &str,
    invariant_manifest_hashes: &[&str],
    engine_version: &str,
    ir_version: &str,
) -> String {
    let mut invariants = invariant_manifest_hashes.to_vec();
    invariants.sort_unstable();

    let mut hasher = Sha256::new();
    update_component(&mut hasher, DOMAIN);
    update_component(&mut hasher, policy_bundle_hash.as_bytes());
    update_component(&mut hasher, &(invariants.len() as u64).to_be_bytes());
    for invariant in invariants {
        update_component(&mut hasher, invariant.as_bytes());
    }
    update_component(&mut hasher, engine_version.as_bytes());
    update_component(&mut hasher, ir_version.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn active_pg_effective_policy_id(policy_bundle_hash: &str) -> String {
    compute_effective_policy_id(
        policy_bundle_hash,
        &[AXIS_PG_INVARIANT_VERSION],
        AXIS_DECISION_ENGINE_VERSION,
        PG_IR_VERSION,
    )
}

pub fn active_mysql_effective_policy_id(policy_bundle_hash: &str) -> String {
    compute_effective_policy_id(
        policy_bundle_hash,
        &[AXIS_MYSQL_INVARIANT_VERSION],
        AXIS_DECISION_ENGINE_VERSION,
        IR_VERSION,
    )
}

fn update_component(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::{
        active_mysql_effective_policy_id, compute_effective_policy_id,
        AXIS_DECISION_ENGINE_VERSION, AXIS_MYSQL_INVARIANT_VERSION, AXIS_PG_INVARIANT_VERSION,
        IR_VERSION,
    };

    #[test]
    fn same_inputs_produce_same_effective_policy_id() {
        let first = compute_effective_policy_id("bundle", &["b", "a"], "engine", "0");
        let second = compute_effective_policy_id("bundle", &["a", "b"], "engine", "0");
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn declared_engine_version_changes_effective_policy_id() {
        let first = compute_effective_policy_id(
            "bundle",
            &[AXIS_PG_INVARIANT_VERSION],
            AXIS_DECISION_ENGINE_VERSION,
            IR_VERSION,
        );
        let bumped = format!("{AXIS_DECISION_ENGINE_VERSION}-bumped-for-test");
        let second = compute_effective_policy_id(
            "bundle",
            &[AXIS_PG_INVARIANT_VERSION],
            &bumped,
            IR_VERSION,
        );
        assert_ne!(first, second);
    }

    #[test]
    fn active_identity_is_independent_of_source_bytes_and_build_commit() {
        let source = include_str!("effective_policy.rs");
        let source_bytes_macro = ["include_", "bytes!"].concat();
        let build_commit_env = ["AXIS_GIT_", "COMMIT"].concat();
        assert!(!source.contains(&source_bytes_macro));
        assert!(!source.contains(&build_commit_env));
    }

    #[test]
    fn mysql_identity_uses_its_own_invariant() {
        let bundle = "mysql-bundle";
        assert_eq!(
            active_mysql_effective_policy_id(bundle),
            compute_effective_policy_id(
                bundle,
                &[AXIS_MYSQL_INVARIANT_VERSION],
                AXIS_DECISION_ENGINE_VERSION,
                IR_VERSION,
            )
        );
        assert_ne!(AXIS_MYSQL_INVARIANT_VERSION, AXIS_PG_INVARIANT_VERSION);
    }
    #[test]
    fn pg_cutover_identity_chain_preserves_mysql() {
        let bundle = "b9040611f11c45bc038c0d1b3a29dc2e45d18d6aa0d8319c6abcc29ba2c91800";
        let old = compute_effective_policy_id(
            bundle,
            &["protocol-pg-invariants/3"],
            AXIS_DECISION_ENGINE_VERSION,
            "0",
        );
        let new = super::active_pg_effective_policy_id(bundle);
        let mysql = active_mysql_effective_policy_id(bundle);
        assert_eq!(super::PG_IR_VERSION, "1");
        assert_eq!(AXIS_PG_INVARIANT_VERSION, "protocol-pg-invariants/5");
        assert_eq!(
            old,
            "ded817ca9d6cb86e1e0e6c1646107e8e3ece4f0e01721bbc9b81b5784e069b0f"
        );
        assert_eq!(
            new,
            "3219780a1fa643e6ff087e08dc818d8ebf8c5eda599807d93b333e1cc620a4f0"
        );
        assert_eq!(
            mysql,
            "f60a3e7482ff1cbe09a56f2e9808b140a33a1d8771f4b45ae443ec2db6ddc002"
        );
        assert_eq!(AXIS_MYSQL_INVARIANT_VERSION, "protocol-mysql-invariants/11");
        assert_eq!(IR_VERSION, "2");
        assert_ne!(old, new);
        println!("PG_CUTOVER_IDENTITY bundle={bundle} old={old} new={new} mysql={mysql} pg_ir={} pg_invariant={AXIS_PG_INVARIANT_VERSION} mysql_ir={IR_VERSION}", super::PG_IR_VERSION);
    }
}
