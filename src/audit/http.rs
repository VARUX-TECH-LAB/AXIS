use std::path::Path;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};

use crate::audit::verifier::{verify_audit_log, AuditVerificationReport};

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub trait AuditLogPathProvider {
    fn audit_log_path(&self) -> &Path;
}

#[allow(
    dead_code,
    reason = "retained API is exercised by optional routes/tests or external evidence flows, not every Clippy target"
)]
pub async fn verify_audit_endpoint<S>(State(state): State<S>) -> Response
where
    S: AuditLogPathProvider + Clone + Send + Sync + 'static,
{
    match verify_audit_log(state.audit_log_path()) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuditVerificationReport::io_error(error.to_string())),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    use super::{verify_audit_endpoint, AuditLogPathProvider};
    use crate::audit::verifier::test_support::valid_audit_log;
    use crate::audit::verifier::AuditVerificationReport;

    #[derive(Clone)]
    struct TestState {
        audit_log_path: PathBuf,
    }

    impl AuditLogPathProvider for TestState {
        fn audit_log_path(&self) -> &Path {
            &self.audit_log_path
        }
    }

    fn test_app(audit_log_path: PathBuf) -> Router {
        Router::new()
            .route("/audit/verify", get(verify_audit_endpoint::<TestState>))
            .with_state(TestState { audit_log_path })
    }

    #[tokio::test]
    async fn audit_verify_endpoint_returns_ok_for_valid_log() {
        let audit_log = valid_audit_log(2);
        let response = test_app(audit_log.path.clone())
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let report = report_from_response(response).await;
        assert!(report.ok);
        assert_eq!(report.total_events, 2);
        assert_eq!(report.verified_events, 2);
    }

    #[tokio::test]
    async fn audit_verify_endpoint_returns_ok_for_verification_failure() {
        let audit_log = valid_audit_log(1);
        std::fs::write(&audit_log.path, "{ invalid json\n").expect("write corrupt audit log");

        let response = test_app(audit_log.path.clone())
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let report = report_from_response(response).await;
        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("invalid_json"));
    }

    #[tokio::test]
    async fn audit_verify_endpoint_returns_server_error_for_unreadable_log() {
        let missing_path = std::env::temp_dir()
            .join(format!("axis-missing-audit-{}", uuid::Uuid::new_v4()))
            .join("audit.log");

        let response = test_app(missing_path)
            .oneshot(
                Request::builder()
                    .uri("/audit/verify")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let report = report_from_response(response).await;
        assert!(!report.ok);
        assert_eq!(report.error_code.as_deref(), Some("io_error"));
    }

    async fn report_from_response(response: axum::response::Response) -> AuditVerificationReport {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).expect("parse audit verification response")
    }
}
