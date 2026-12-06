//! Closed PostgreSQL function-name gate. This is name evidence, not catalog resolution.
//! Unqualified builtins can be shadowed by better overloads; see PHASE8B0_REPORT.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FunctionClass {
    Native,
    Opaque,
    Red,
    SessionConfig,
}

/// Every entry records its safety argument and the traffic/control source.
pub(super) const NATIVE_FUNCTIONS: &[(&str, &str, &str)] = &[
    (
        "count",
        "Counts input rows without persistent writes.",
        "JDBC:487; aggregate controls",
    ),
    (
        "sum",
        "Reduces numeric inputs without persistent writes.",
        "aggregate controls",
    ),
    (
        "avg",
        "Computes a numeric mean without persistent writes.",
        "aggregate controls",
    ),
    (
        "min",
        "Selects the least input value without persistent writes.",
        "aggregate controls",
    ),
    (
        "max",
        "Selects the greatest input value without persistent writes.",
        "aggregate controls",
    ),
    (
        "array_agg",
        "Collects input values into a result array.",
        "aggregate controls",
    ),
    (
        "string_agg",
        "Collects input strings into a result string.",
        "aggregate controls",
    ),
    (
        "bool_and",
        "Reduces boolean input values.",
        "aggregate controls",
    ),
    (
        "bool_or",
        "Reduces boolean input values.",
        "aggregate controls",
    ),
    (
        "lower",
        "Converts input text case without persistent writes.",
        "string controls; shadow probe",
    ),
    (
        "upper",
        "Converts input text case without persistent writes.",
        "string controls",
    ),
    (
        "length",
        "Returns input length without persistent writes.",
        "string controls",
    ),
    (
        "octet_length",
        "Returns input byte length without persistent writes.",
        "string controls",
    ),
    (
        "concat",
        "Builds a result string from arguments.",
        "string controls",
    ),
    (
        "concat_ws",
        "Builds a separated result string from arguments.",
        "string controls",
    ),
    (
        "substr",
        "Returns a slice of input text.",
        "string controls",
    ),
    (
        "substring",
        "Returns a slice of input text.",
        "string controls",
    ),
    (
        "btrim",
        "Removes boundary characters from input text.",
        "string controls",
    ),
    (
        "ltrim",
        "Removes leading characters from input text.",
        "string controls",
    ),
    (
        "rtrim",
        "Removes trailing characters from input text.",
        "string controls",
    ),
    (
        "replace",
        "Returns text with substitutions made in memory.",
        "string controls",
    ),
    (
        "split_part",
        "Returns one component of input text.",
        "string controls",
    ),
    (
        "strpos",
        "Returns an input substring position.",
        "string controls",
    ),
    (
        "format",
        "Formats arguments into a result string.",
        "string controls",
    ),
    (
        "left",
        "Returns the initial characters of input text.",
        "string controls",
    ),
    (
        "right",
        "Returns the final characters of input text.",
        "string controls",
    ),
    (
        "now",
        "Reads the transaction start timestamp.",
        "src/pgwire/tests.rs; tests/checkpoints.rs; date controls",
    ),
    (
        "transaction_timestamp",
        "Reads the transaction start timestamp.",
        "date controls",
    ),
    (
        "statement_timestamp",
        "Reads the statement start timestamp.",
        "date controls",
    ),
    (
        "clock_timestamp",
        "Reads wall-clock time without persistent writes.",
        "date controls",
    ),
    (
        "date_trunc",
        "Computes a truncated date/time value.",
        "date controls",
    ),
    (
        "date_part",
        "Extracts a date/time component.",
        "date controls",
    ),
    ("age", "Computes a timestamp difference.", "date controls"),
    (
        "current_schema",
        "Reads the current schema name.",
        "driver introspection controls",
    ),
    (
        "current_schemas",
        "Reads the effective schema search list.",
        "driver introspection controls",
    ),
    (
        "current_database",
        "Reads the current database name.",
        "driver introspection controls",
    ),
    (
        "current_setting",
        "Reads a GUC value without changing it.",
        "driver introspection controls",
    ),
    (
        "version",
        "Reads the server version string.",
        "driver introspection controls",
    ),
    (
        "format_type",
        "Formats a catalog type identifier.",
        "driver introspection controls",
    ),
    (
        "pg_get_expr",
        "Deparses a stored expression without executing it.",
        "asyncpg introspection; driver controls",
    ),
    (
        "pg_get_constraintdef",
        "Deparses a constraint without executing it.",
        "driver introspection controls",
    ),
    (
        "pg_get_indexdef",
        "Deparses an index definition without executing it.",
        "driver introspection controls",
    ),
    (
        "pg_get_viewdef",
        "Deparses a view without executing its query.",
        "driver introspection controls",
    ),
    (
        "pg_get_functiondef",
        "Returns a function definition without executing its body.",
        "driver introspection controls",
    ),
    (
        "pg_get_function_arguments",
        "Formats catalog argument metadata.",
        "driver introspection controls",
    ),
    (
        "pg_get_function_identity_arguments",
        "Formats catalog identity argument metadata.",
        "driver introspection controls",
    ),
    (
        "pg_get_function_result",
        "Formats catalog return-type metadata.",
        "driver introspection controls",
    ),
    (
        "pg_get_userbyid",
        "Reads a role name from a catalog identifier.",
        "driver introspection controls",
    ),
    (
        "pg_get_serial_sequence",
        "Reads the sequence dependency name without advancing it.",
        "driver introspection controls",
    ),
    (
        "pg_table_is_visible",
        "Checks catalog relation visibility.",
        "driver introspection controls",
    ),
    (
        "pg_type_is_visible",
        "Checks catalog type visibility.",
        "driver introspection controls",
    ),
    (
        "pg_function_is_visible",
        "Checks catalog function visibility.",
        "driver introspection controls",
    ),
    (
        "has_table_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_schema_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_database_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_sequence_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_function_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_column_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "has_any_column_privilege",
        "Checks privileges without granting or revoking them.",
        "driver introspection controls",
    ),
    (
        "unnest",
        "Expands an input array without persistent writes.",
        "asyncpg introspection; array controls",
    ),
    (
        "array_length",
        "Reads an input array dimension length.",
        "array controls",
    ),
    (
        "cardinality",
        "Counts elements in an input array.",
        "array controls",
    ),
    (
        "array_to_string",
        "Formats an input array as text.",
        "array controls",
    ),
    (
        "pg_sleep",
        "Waits without persistent or session-state writes; resource cost remains.",
        "postgres-drivers cancel test:423; src/pgwire/tests.rs:3781,3897",
    ),
    (
        "nextval",
        "EXCEPTION: advances a sequence for ORM IDs; no application-table DML.",
        "sequence proposal; Hibernate PostgreSQLSequenceSupport",
    ),
    (
        "currval",
        "Reads the session-local last value for a sequence.",
        "sequence proposal",
    ),
    (
        "lastval",
        "Reads the session-local last sequence value.",
        "sequence proposal",
    ),
];

pub(super) const RED_FUNCTIONS: &[(&str, &str)] = &[
    ("pg_read_file", "Reads server filesystem contents."),
    ("pg_read_binary_file", "Reads server filesystem bytes."),
    ("pg_ls_dir", "Lists server filesystem entries."),
    ("pg_stat_file", "Reads server filesystem metadata."),
    ("lo_import", "Imports a server file into a large object."),
    ("lo_export", "Writes a large object to a server file."),
    ("lo_create", "Creates a persistent large object."),
    ("lo_creat", "Creates a persistent large object."),
    ("lo_unlink", "Deletes a persistent large object."),
    ("lo_put", "Writes persistent large-object bytes."),
    (
        "lo_from_bytea",
        "Creates a persistent large object from bytes.",
    ),
    (
        "lo_open",
        "Creates a session large-object descriptor, including write access.",
    ),
    ("lo_close", "Mutates session large-object descriptor state."),
    ("lo_lseek", "Mutates a session large-object cursor."),
    ("lo_lseek64", "Mutates a session large-object cursor."),
    ("lo_truncate", "Truncates persistent large-object contents."),
    (
        "lo_truncate64",
        "Truncates persistent large-object contents.",
    ),
    (
        "lowrite",
        "Writes persistent large-object bytes (native name has no underscore).",
    ),
    ("pg_terminate_backend", "Terminates another backend."),
    ("pg_cancel_backend", "Cancels another backend query."),
    ("pg_reload_conf", "Reloads server configuration."),
    ("pg_rotate_logfile", "Rotates server log files."),
    ("setval", "Sets persistent sequence state arbitrarily."),
];

pub(super) fn classify(parts: &[String]) -> FunctionClass {
    let Some(name) = parts.last() else {
        return FunctionClass::Opaque;
    };
    // Hard deny is schema-independent and conservative for quoted case variants.
    let folded = name.to_ascii_lowercase();
    if folded.starts_with("dblink") // Remote SQL can read/write other databases.
        || RED_FUNCTIONS.iter().any(|(red, _)| *red == folded)
    {
        return FunctionClass::Red;
    }
    // The parser folds unquoted identifiers; quoted mixed/upper case stays opaque.
    let builtin_namespace = parts.len() == 1 || (parts.len() == 2 && parts[0] == "pg_catalog");
    // Existing exception: only classifier-validated allowlisted GUC changes are safe.
    if builtin_namespace && name == "set_config" {
        return FunctionClass::SessionConfig;
    }
    if builtin_namespace
        && NATIVE_FUNCTIONS
            .iter()
            .any(|(native, _, _)| *native == name)
    {
        FunctionClass::Native
    } else {
        FunctionClass::Opaque
    }
}
