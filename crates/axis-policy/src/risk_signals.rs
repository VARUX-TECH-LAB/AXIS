#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskSignalProtocol {
    Postgres,
    MySql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskSignalShape {
    Exact(&'static str),
    Prefix(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskSignalDefinition {
    pub protocol: RiskSignalProtocol,
    pub shape: RiskSignalShape,
    pub producer: &'static str,
}

impl RiskSignalDefinition {
    pub fn matches(self, value: &str) -> bool {
        match self.shape {
            RiskSignalShape::Exact(name) => name.eq_ignore_ascii_case(value),
            RiskSignalShape::Prefix(prefix) => {
                value
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                    && value.len() > prefix.len()
            }
        }
    }
}

macro_rules! exact {
    ($protocol:ident, $name:literal, $producer:literal) => {
        RiskSignalDefinition {
            protocol: RiskSignalProtocol::$protocol,
            shape: RiskSignalShape::Exact($name),
            producer: $producer,
        }
    };
}

/// Source-derived registry. Names deliberately retain their Phase 1 spelling;
/// protocol namespaces are deferred to the later decision-engine phase.
pub const RISK_SIGNAL_REGISTRY: &[RiskSignalDefinition] = &[
    exact!(
        Postgres,
        "opaque_function_call",
        "src/gate/classifier.rs:scan_function_calls"
    ),
    exact!(Postgres, "select_for_update", "src/gate/classifier.rs:500"),
    exact!(Postgres, "select_into", "src/gate/classifier.rs:504"),
    exact!(Postgres, "cte_write", "src/gate/classifier.rs:508"),
    exact!(Postgres, "insert_values", "src/gate/classifier.rs:541"),
    exact!(
        Postgres,
        "scope_has_tenant_id",
        "src/gate/classifier.rs:550,1028"
    ),
    exact!(
        Postgres,
        "missing_tenant_id",
        "src/gate/classifier.rs:552,1030"
    ),
    exact!(
        Postgres,
        "missing_scope_for_write",
        "src/gate/classifier.rs:553,563,600,630"
    ),
    exact!(
        Postgres,
        "scope_has_actor_or_user_id",
        "src/gate/classifier.rs:556"
    ),
    exact!(
        Postgres,
        "missing_actor_or_user_id",
        "src/gate/classifier.rs:562"
    ),
    exact!(
        Postgres,
        "bulk_operation",
        "src/gate/classifier.rs:569,1609"
    ),
    exact!(
        Postgres,
        "missing_where_clause",
        "src/gate/classifier.rs:591"
    ),
    exact!(Postgres, "broad_update", "src/gate/classifier.rs:592,595"),
    exact!(
        Postgres,
        "delete_without_where",
        "src/gate/classifier.rs:621"
    ),
    exact!(Postgres, "broad_delete", "src/gate/classifier.rs:622,625"),
    exact!(Postgres, "scope_has_id", "src/gate/classifier.rs:1033"),
    exact!(Postgres, "missing_id", "src/gate/classifier.rs:1035"),
    exact!(Postgres, "broad_where", "src/gate/classifier.rs:1038"),
    exact!(Postgres, "ddl_operation", "src/gate/classifier.rs:750,1604"),
    exact!(Postgres, "ddl_drop", "src/gate/classifier.rs:1044"),
    exact!(Postgres, "ddl_truncate", "src/gate/classifier.rs:1045"),
    exact!(Postgres, "ddl_alter", "src/gate/classifier.rs:1046"),
    exact!(Postgres, "ddl_create", "src/gate/classifier.rs:1050"),
    exact!(
        Postgres,
        "transaction_control",
        "src/gate/classifier.rs:1519"
    ),
    exact!(Postgres, "session_control", "src/gate/classifier.rs:1534"),
    exact!(
        Postgres,
        "session_parameter_control",
        "src/gate/classifier.rs:1542"
    ),
    exact!(
        Postgres,
        "session_parameter_set",
        "src/gate/classifier.rs:1545"
    ),
    exact!(
        Postgres,
        "session_parameter_reset",
        "src/gate/classifier.rs:1549"
    ),
    exact!(
        Postgres,
        "session_parameter_reset_all",
        "src/gate/classifier.rs:1553"
    ),
    exact!(
        Postgres,
        "session_parameter_show",
        "src/gate/classifier.rs:1556"
    ),
    RiskSignalDefinition {
        protocol: RiskSignalProtocol::Postgres,
        shape: RiskSignalShape::Prefix("session_parameter:"),
        producer: "src/gate/classifier.rs:1546,1550,1558,1560",
    },
    exact!(
        Postgres,
        "prepared_statement_lifecycle",
        "src/gate/classifier.rs:1587"
    ),
    exact!(Postgres, "prod_write", "src/gate/classifier.rs:1601"),
    exact!(Postgres, "unknown_target", "src/gate/classifier.rs:1612"),
    exact!(Postgres, "unknown_scope", "src/gate/classifier.rs:1615"),
    exact!(Postgres, "cross_schema", "src/gate/classifier.rs:1622"),
    exact!(Postgres, "critical_table", "src/gate/classifier.rs:1635"),
    exact!(Postgres, "low_risk_table", "src/gate/classifier.rs:1638"),
    exact!(
        Postgres,
        "unsupported_sql_shape",
        "src/pgwire/envelope.rs:280"
    ),
    exact!(Postgres, "sql_rejected", "src/gate/listener.rs:5551"),
    exact!(
        Postgres,
        "prepared_statement_rejected",
        "src/gate/listener.rs:3904"
    ),
    exact!(
        MySql,
        "file_io",
        "protocol-mysql/src/classifier.rs:134,193,198"
    ),
    exact!(MySql, "data_export", "protocol-mysql/src/classifier.rs:135"),
    exact!(
        MySql,
        "select_into_outfile",
        "protocol-mysql/src/classifier.rs:124"
    ),
    exact!(
        MySql,
        "select_into_dumpfile",
        "protocol-mysql/src/classifier.rs:125"
    ),
    exact!(
        MySql,
        "routine_call",
        "protocol-mysql/src/classifier.rs:161"
    ),
    exact!(
        MySql,
        "opaque_routine",
        "protocol-mysql/src/classifier.rs:161"
    ),
    exact!(
        MySql,
        "dcl_operation",
        "protocol-mysql/src/classifier.rs:174"
    ),
    exact!(
        MySql,
        "authz_change",
        "protocol-mysql/src/classifier.rs:174"
    ),
    exact!(
        MySql,
        "load_data_local",
        "protocol-mysql/src/classifier.rs:194"
    ),
    exact!(
        MySql,
        "client_file_read",
        "protocol-mysql/src/classifier.rs:195"
    ),
    exact!(MySql, "load_data", "protocol-mysql/src/classifier.rs:198"),
    exact!(MySql, "replication", "protocol-mysql/src/classifier.rs:237"),
    exact!(
        MySql,
        "process_control",
        "protocol-mysql/src/classifier.rs:250"
    ),
    exact!(
        MySql,
        "cross_session",
        "protocol-mysql/src/classifier.rs:250"
    ),
    exact!(
        MySql,
        "ddl_operation",
        "protocol-mysql/src/classifier.rs:263"
    ),
    exact!(
        MySql,
        "transaction_control",
        "protocol-mysql/src/classifier.rs:276"
    ),
    exact!(
        MySql,
        "session_control",
        "protocol-mysql/src/classifier.rs:289"
    ),
    exact!(
        MySql,
        "unsupported",
        "protocol-mysql/src/classifier.rs:336,377"
    ),
    exact!(
        MySql,
        "mysql.effect.no_op",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.read",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.write",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.ddl",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.dcl",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.transaction_control",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.session_control",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.administrative",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.file_io",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.routine_call",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.replication",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.process_control",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.category.unsupported",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.test.allow_tx_write",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.test.allow_write_table",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.test.require_approval_write_table",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.test.allow_ddl",
        "protocol-mysql/src/policy_bridge.rs"
    ),
    exact!(
        MySql,
        "mysql.test.file_io_require_approval",
        "protocol-mysql/src/policy_bridge.rs"
    ),
];

pub fn is_registered_postgres_signal(value: &str) -> bool {
    RISK_SIGNAL_REGISTRY.iter().copied().any(|definition| {
        definition.protocol == RiskSignalProtocol::Postgres && definition.matches(value)
    })
}

pub fn is_registered_signal(value: &str) -> bool {
    RISK_SIGNAL_REGISTRY
        .iter()
        .copied()
        .any(|definition| definition.matches(value))
}

#[cfg(test)]
mod tests {
    use super::is_registered_postgres_signal;

    #[test]
    fn known_exact_and_family_signals_are_registered() {
        assert!(is_registered_postgres_signal("select_for_update"));
        assert!(is_registered_postgres_signal(
            "session_parameter:search_path"
        ));
        assert!(!is_registered_postgres_signal("critical_tabel"));
    }
}
