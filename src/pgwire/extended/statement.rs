use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct StatementState {
    pub statement_name: String,
    pub sql_template: String,
    pub parameter_type_oids: Vec<u32>,
    pub created_at: DateTime<Utc>,
}

impl StatementState {
    pub fn new(
        statement_name: impl Into<String>,
        sql_template: impl Into<String>,
        parameter_type_oids: Vec<u32>,
    ) -> Self {
        Self {
            statement_name: statement_name.into(),
            sql_template: sql_template.into(),
            parameter_type_oids,
            created_at: Utc::now(),
        }
    }
}
