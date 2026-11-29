use crate::pgwire::responder::PgErrorResponse;

#[derive(Debug, Clone, Copy)]
pub enum PgwireErrorKind {
    Block,
    ApprovalRequired,
    UnsupportedFeature,
    InternalFailClosed,
    BackendUnavailable,
    AuditUnavailable,
    PolicyUnavailable,
    ProtocolViolation,
    QueryTooLarge,
}

impl PgwireErrorKind {
    fn sqlstate(self) -> &'static str {
        match self {
            Self::Block => "42501",
            Self::ApprovalRequired => "P0001",
            Self::UnsupportedFeature => "0A000",
            Self::InternalFailClosed => "XX000",
            Self::BackendUnavailable => "08006",
            Self::AuditUnavailable => "XX000",
            Self::PolicyUnavailable => "XX000",
            Self::ProtocolViolation => "08P01",
            Self::QueryTooLarge => "54000",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Block => "query blocked by policy",
            Self::ApprovalRequired => "AXIS policy requires approval before execution",
            Self::UnsupportedFeature => {
                "AXIS Native PG lab mode does not support this protocol path"
            }
            Self::InternalFailClosed => "AXIS failed closed before PostgreSQL execution",
            Self::BackendUnavailable => "AXIS could not reach backend PostgreSQL",
            Self::AuditUnavailable => "AXIS audit evidence is unavailable; request failed closed",
            Self::PolicyUnavailable => "AXIS policy is unavailable; request failed closed",
            Self::ProtocolViolation => "AXIS rejected an invalid PostgreSQL wire message",
            Self::QueryTooLarge => "AXIS rejected an oversized PostgreSQL Simple Query message",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Block => "Review AXIS audit evidence for the request id.",
            Self::ApprovalRequired => {
                "Submit approval out-of-band and retry after approval is granted."
            }
            Self::UnsupportedFeature => {
                "Use Simple Query only in this lab PoC; Extended Query and COPY are unsupported."
            }
            Self::InternalFailClosed => {
                "Retry only after the AXIS operator confirms system health."
            }
            Self::BackendUnavailable => "Check AXIS backend PostgreSQL connectivity.",
            Self::AuditUnavailable => {
                "Check AXIS audit WAL health and operator logs; restore or intentionally reset local lab audit files before retrying."
            }
            Self::PolicyUnavailable => "Restore AXIS policy availability before retrying.",
            Self::ProtocolViolation => {
                "Use a PostgreSQL client mode compatible with Simple Query lab mode."
            }
            Self::QueryTooLarge => "Reduce the SQL message size and retry.",
        }
    }
}

pub fn pg_error(
    kind: PgwireErrorKind,
    axis_request_id: &str,
    decision: &str,
    reason: &str,
    approval_ticket_id: Option<&str>,
) -> PgErrorResponse {
    let ticket_detail = approval_ticket_id
        .map(|ticket| format!("; approval_ticket_id={ticket}"))
        .unwrap_or_default();
    PgErrorResponse {
        severity: "ERROR",
        sqlstate: kind.sqlstate(),
        message: kind.message().to_string(),
        detail: format!(
            "axis_request_id={axis_request_id}; source=pgwire; query_mode=simple; decision={decision}; reason={reason}{ticket_detail}"
        ),
        hint: kind.hint().to_string(),
    }
}
