//! Closed subset of MySQL 8.4 native functions that introduces no table target.
//!
//! Source: https://dev.mysql.com/doc/refman/8.4/en/built-in-function-reference.html
//! Resolution: https://dev.mysql.com/doc/refman/8.4/en/function-resolution.html
//! This is deliberately not the complete directory: file I/O, locking, session
//! mutators, replication and internal functions are not opened by this list.
//! Adding a name requires a matching SQL specimen in the coverage test below.

pub(crate) const BUILTINS: &[&str] = &[
    "ABS",
    "AVG",
    "COALESCE",
    "CONCAT",
    "CONCAT_WS",
    "CONNECTION_ID",
    "COUNT",
    "DATABASE",
    "LOWER",
    "MAX",
    "MIN",
    "NOW",
    "SUM",
    "UPPER",
];

pub(crate) fn contains(name: &str) -> bool {
    BUILTINS
        .binary_search(&name.to_ascii_uppercase().as_str())
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effects::extract_effects;
    use axis_contract::{Effect, TargetKind, UnknownReason};

    #[test]
    fn phase5a3_closed_list_has_a_specimen_for_every_name() {
        let specimens = [
            "ABS(-1)",
            "AVG(id)",
            "COALESCE(NULL, 1)",
            "CONCAT('a', 'b')",
            "CONCAT_WS(',', 'a', 'b')",
            "CONNECTION_ID()",
            "COUNT(*)",
            "DATABASE()",
            "LOWER('A')",
            "MAX(id)",
            "MIN(id)",
            "NOW()",
            "SUM(id)",
            "UPPER('a')",
        ];
        assert!(BUILTINS.windows(2).all(|pair| pair[0] < pair[1]));
        let tested: Vec<_> = specimens
            .iter()
            .map(|sql| sql.split_once('(').unwrap().0)
            .collect();
        assert_eq!(tested, BUILTINS);
        for expression in specimens {
            let effects = extract_effects(&format!("SELECT {expression} FROM t"), "db");
            println!(
                "BUILTIN {expression} {}",
                serde_json::to_string(&effects).unwrap()
            );
            assert!(!effects
                .unknown()
                .iter()
                .any(|u| u.reason == UnknownReason::StoredRoutineBody));
            assert_eq!(effects.effects().len(), 1, "{expression}");
            let pair = effects.effects().first().unwrap();
            assert_eq!(pair.target.kind, TargetKind::Relation);
            assert_eq!(pair.target.name.as_deref(), Some("t"));
            assert_eq!(pair.effect, Effect::Read);
        }
    }
}
