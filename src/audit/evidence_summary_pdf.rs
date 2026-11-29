use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::audit::evidence_package::{
    ApprovalVerificationReport, ChainVerificationReport, EvidenceArtifact, EvidenceManifest,
};

pub const SUMMARY_PDF_FILE: &str = "AXIS_EVIDENCE_SUMMARY.pdf";

const PAGE_WIDTH: f32 = 612.0;
const PAGE_HEIGHT: f32 = 792.0;
const CONTENT_TOP: f32 = 724.0;
const CONTENT_BOTTOM: f32 = 62.0;

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvidenceVerdict {
    Verified,
    VerifiedWithWarnings,
    Failed,
    UnsignedTestPackage,
}

impl EvidenceVerdict {
    fn label(&self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::VerifiedWithWarnings => "VERIFIED_WITH_WARNINGS",
            Self::Failed => "FAILED",
            Self::UnsignedTestPackage => "UNSIGNED_TEST_PACKAGE",
        }
    }

    fn colors(&self) -> (Color, Color) {
        match self {
            Self::Verified => (Color::rgb(0.90, 0.97, 0.93), Color::rgb(0.08, 0.40, 0.20)),
            Self::VerifiedWithWarnings | Self::UnsignedTestPackage => {
                (Color::rgb(1.00, 0.96, 0.84), Color::rgb(0.63, 0.37, 0.02))
            }
            Self::Failed => (Color::rgb(0.99, 0.90, 0.90), Color::rgb(0.62, 0.08, 0.08)),
        }
    }
}

#[derive(Debug, Clone)]
struct SummaryData {
    manifest: EvidenceManifest,
    chain_report: ChainVerificationReport,
    approval_report: ApprovalVerificationReport,
    export_metadata: Value,
    audit_events: Vec<Value>,
    approvals: Vec<Value>,
    artifact_rows: Vec<ArtifactRow>,
    verdict: EvidenceVerdict,
    warnings: Vec<String>,
    hard_failures: Vec<String>,
}

#[derive(Debug, Clone)]
struct ArtifactRow {
    path: String,
    artifact_type: String,
    sha256: String,
    status: String,
}

pub fn generate_evidence_summary_pdf(
    package_root: &Path,
    manifest: &EvidenceManifest,
) -> anyhow::Result<()> {
    let data = SummaryData::load(package_root, manifest)?;
    let bytes = render_summary_pdf(&data).context("summary_pdf_render_failed")?;
    if bytes.len() < 1024 {
        bail!("summary_pdf_generation_failed: rendered PDF is unexpectedly small");
    }

    let path = package_root.join(SUMMARY_PDF_FILE);
    let mut file = fs::File::create(&path)
        .with_context(|| format!("summary_pdf_write_failed: {}", path.display()))?;
    file.write_all(&bytes)
        .with_context(|| format!("summary_pdf_write_failed: {}", path.display()))?;
    file.flush()
        .with_context(|| format!("summary_pdf_write_failed: {}", path.display()))?;
    Ok(())
}

impl SummaryData {
    fn load(package_root: &Path, manifest: &EvidenceManifest) -> anyhow::Result<Self> {
        let chain_report: ChainVerificationReport = read_json(
            package_root.join("verification/chain-verification-report.json"),
            "chain_verification_report_unreadable",
        )?;
        let approval_report: ApprovalVerificationReport = read_json(
            package_root.join("verification/approval-verification-report.json"),
            "approval_verification_report_unreadable",
        )?;
        let export_metadata: Value = read_json(
            package_root.join("verification/export-metadata.json"),
            "export_metadata_unreadable",
        )?;
        let audit_events = read_jsonl(package_root.join("audit-events.jsonl"))?;
        let approvals = read_jsonl(package_root.join("approvals.jsonl"))?;
        let artifact_rows = artifact_rows(package_root, &manifest.artifacts)?;
        let (verdict, warnings, hard_failures) =
            classify_verdict(manifest, &chain_report, &approval_report, &artifact_rows);

        Ok(Self {
            manifest: manifest.clone(),
            chain_report,
            approval_report,
            export_metadata,
            audit_events,
            approvals,
            artifact_rows,
            verdict,
            warnings,
            hard_failures,
        })
    }
}

fn read_json<T: DeserializeOwned>(path: PathBuf, reason: &'static str) -> anyhow::Result<T> {
    let bytes = fs::read(&path).with_context(|| format!("{reason}: {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("{reason}: {}", path.display()))
}

fn read_jsonl(path: PathBuf) -> anyhow::Result<Vec<Value>> {
    let text = fs::read_to_string(&path)
        .with_context(|| format!("summary_pdf_jsonl_unreadable: {}", path.display()))?;
    let mut values = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str(line).with_context(|| {
            format!(
                "summary_pdf_jsonl_parse_failed: {} line {}",
                path.display(),
                index + 1
            )
        })?;
        values.push(value);
    }
    Ok(values)
}

fn artifact_rows(root: &Path, artifacts: &[EvidenceArtifact]) -> anyhow::Result<Vec<ArtifactRow>> {
    let mut rows = Vec::new();
    for artifact in artifacts {
        let path = artifact.path.replace('\\', "/");
        let (display_hash, status) = if path == SUMMARY_PDF_FILE && !root.join(&path).exists() {
            ("see final manifest".to_string(), "INCLUDED".to_string())
        } else {
            let bytes = fs::read(root.join(&path))
                .with_context(|| format!("summary_pdf_artifact_missing: {}", path))?;
            let actual = format!("{:x}", Sha256::digest(&bytes));
            let status = if actual == artifact.sha256 {
                "INCLUDED".to_string()
            } else {
                "HASH_MISMATCH".to_string()
            };
            (artifact.sha256.clone(), status)
        };

        rows.push(ArtifactRow {
            path,
            artifact_type: artifact.artifact_type.clone(),
            sha256: display_hash,
            status,
        });
    }
    rows.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(rows)
}

fn classify_verdict(
    manifest: &EvidenceManifest,
    chain_report: &ChainVerificationReport,
    approval_report: &ApprovalVerificationReport,
    artifact_rows: &[ArtifactRow],
) -> (EvidenceVerdict, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut hard_failures = Vec::new();

    if !manifest.audit_chain.chain_verified || !chain_report.chain_verified {
        hard_failures.push("Audit chain verification failed.".to_string());
    }
    if !chain_report.failures.is_empty() {
        hard_failures.push(format!(
            "Audit chain report contains {} failure(s).",
            chain_report.failures.len()
        ));
    }
    if !approval_report.at_most_once_verified {
        hard_failures.push("Approval at-most-once verification failed.".to_string());
    }
    if !approval_report.failures.is_empty() {
        hard_failures.push(format!(
            "Approval verification report contains {} failure(s).",
            approval_report.failures.len()
        ));
    }
    if artifact_rows
        .iter()
        .any(|row| row.status != "INCLUDED" && row.path != SUMMARY_PDF_FILE)
    {
        hard_failures.push("One or more artifact hashes failed verification.".to_string());
    }
    if manifest.policy.policy_sha256.trim().is_empty() {
        hard_failures.push("Policy SHA-256 is missing.".to_string());
    }
    if !policy_hash_matches_artifact(manifest) {
        hard_failures.push("Policy SHA-256 does not match the policy artifact.".to_string());
    }

    let unsigned = manifest
        .signature
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("none")
        == "none";
    if unsigned {
        warnings.push("Package is unsigned.".to_string());
    }
    if manifest.redaction_mode == "raw_sql_enabled" {
        warnings.push("Raw SQL export was enabled.".to_string());
    }
    if manifest.approvals.manual_review_count > 0 {
        warnings.push("One or more approvals require manual review.".to_string());
    }

    let verdict = if !hard_failures.is_empty() {
        EvidenceVerdict::Failed
    } else if unsigned {
        EvidenceVerdict::UnsignedTestPackage
    } else if warnings.is_empty() {
        EvidenceVerdict::Verified
    } else {
        EvidenceVerdict::VerifiedWithWarnings
    };

    (verdict, warnings, hard_failures)
}

fn policy_hash_matches_artifact(manifest: &EvidenceManifest) -> bool {
    manifest.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "axis.policy" && artifact.sha256 == manifest.policy.policy_sha256
    })
}

fn render_summary_pdf(data: &SummaryData) -> anyhow::Result<Vec<u8>> {
    let mut pdf = PdfBuilder::new();
    render_executive_summary(&mut pdf, data)?;
    render_decision_timeline(&mut pdf, data)?;
    render_policy_evidence(&mut pdf, data)?;
    render_audit_chain(&mut pdf, data)?;
    render_approval_lifecycle(&mut pdf, data)?;
    render_artifact_integrity(&mut pdf, data)?;
    render_verification_instructions(&mut pdf, data)?;
    pdf.finish()
}

fn render_executive_summary(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 1, "Executive Summary");

    page.text_bold(46.0, 688.0, 24.0, "AXIS Evidence Summary Report");
    page.text(
        46.0,
        666.0,
        12.0,
        "Deterministic Execution Security Evidence Package",
    );
    page.text(
        46.0,
        642.0,
        10.0,
        "ZIP proves. PDF explains. Manifest verifies.",
    );

    let (fill, stroke) = data.verdict.colors();
    page.fill_rect(374.0, 650.0, 190.0, 56.0, fill);
    page.stroke_rect(374.0, 650.0, 190.0, 56.0, stroke, 1.2);
    page.text_bold_colored(390.0, 681.0, 15.0, data.verdict.label(), stroke);
    page.text_colored(390.0, 664.0, 8.5, "Human-readable summary verdict", stroke);
    if !data.warnings.is_empty() {
        page.text_colored(
            390.0,
            653.0,
            7.2,
            &format!("Warnings: {}", data.warnings.len()),
            stroke,
        );
    }

    let signature_mode = signature_mode(&data.manifest);
    let signature_key_id = signature_field(&data.manifest, "key_id");
    let signature_signed_at = signature_field(&data.manifest, "signed_at");
    let verification_command = if signature_is_signed(&data.manifest) {
        "axis_evidence_bundle_verify.py --require-signature --public-key-file <public_key.json>"
            .to_string()
    } else {
        "axis_evidence_bundle_verify.py --bundle <package.zip>".to_string()
    };
    let fields = vec![
        ("Package ID", data.manifest.package_id.clone()),
        ("Tenant", data.manifest.tenant.clone()),
        ("Environment", data.manifest.environment.clone()),
        ("Export Time", data.manifest.exported_at.clone()),
        (
            "Time Range",
            format!(
                "{} to {}",
                data.manifest.time_range.from, data.manifest.time_range.to
            ),
        ),
        ("AXIS Version", data.manifest.axis_version.clone()),
        ("Signature Mode", signature_mode.clone()),
        ("Key ID", signature_key_id),
        ("Signed At", signature_signed_at),
        ("Verification Command", verification_command),
        ("Redaction Mode", data.manifest.redaction_mode.clone()),
        ("Policy ID", data.manifest.policy.policy_id.clone()),
        (
            "Policy Version",
            data.manifest.policy.policy_version.clone(),
        ),
        ("Policy SHA256", data.manifest.policy.policy_sha256.clone()),
        (
            "Event Count",
            data.manifest.audit_chain.event_count.to_string(),
        ),
        (
            "Approval Count",
            data.manifest.approvals.approval_count.to_string(),
        ),
        (
            "Audit Chain Status",
            bool_status(data.chain_report.chain_verified),
        ),
        (
            "Approval Verification Status",
            bool_status(data.approval_report.at_most_once_verified),
        ),
    ];
    draw_field_grid(&mut page, 46.0, 610.0, &fields);

    let mut y = 130.0;
    if !data.hard_failures.is_empty() {
        page.fill_rect(46.0, y - 10.0, 518.0, 48.0, Color::rgb(0.99, 0.90, 0.90));
        page.stroke_rect(
            46.0,
            y - 10.0,
            518.0,
            48.0,
            Color::rgb(0.62, 0.08, 0.08),
            0.8,
        );
        page.text_bold_colored(
            58.0,
            y + 19.0,
            10.0,
            "Failure Conditions",
            Color::rgb(0.62, 0.08, 0.08),
        );
        page.text_colored(
            58.0,
            y + 5.0,
            8.5,
            &data.hard_failures.join(" "),
            Color::rgb(0.28, 0.04, 0.04),
        );
        y -= 58.0;
    }

    if !signature_is_signed(&data.manifest) {
        page.fill_rect(46.0, y - 12.0, 518.0, 56.0, Color::rgb(1.0, 0.97, 0.86));
        page.stroke_rect(
            46.0,
            y - 12.0,
            518.0,
            56.0,
            Color::rgb(0.69, 0.43, 0.04),
            0.8,
        );
        page.text_bold_colored(
            58.0,
            y + 23.0,
            10.0,
            "Unsigned Package Warning",
            Color::rgb(0.50, 0.30, 0.02),
        );
        draw_wrapped(
            &mut page,
            58.0,
            y + 9.0,
            492.0,
            8.5,
            "This package is unsigned. Artifact hashes and verification reports are present, but the manifest signature is not enabled. Use signed export for auditor/customer delivery.",
            FontStyle::Regular,
            Color::rgb(0.25, 0.16, 0.02),
        );
        y -= 68.0;
    }

    if data.manifest.redaction_mode == "raw_sql_enabled" {
        page.fill_rect(46.0, y - 10.0, 518.0, 36.0, Color::rgb(1.0, 0.93, 0.88));
        page.stroke_rect(
            46.0,
            y - 10.0,
            518.0,
            36.0,
            Color::rgb(0.70, 0.22, 0.10),
            0.8,
        );
        page.text_bold_colored(
            58.0,
            y + 9.0,
            9.0,
            "Raw SQL export was enabled. Handle this report as sensitive evidence.",
            Color::rgb(0.52, 0.13, 0.04),
        );
    }

    pdf.add_page(page);
    Ok(())
}

fn render_decision_timeline(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 2, "Decision Timeline");

    let events = timeline_events(data);
    let mut y = CONTENT_TOP - 34.0;
    if events.is_empty() {
        page.text(
            54.0,
            y,
            10.0,
            "No audit or approval timeline records were exported.",
        );
    }

    for (index, event) in events.iter().take(8).enumerate() {
        let height = 64.0;
        let fill = if index % 2 == 0 {
            Color::rgb(0.97, 0.98, 0.99)
        } else {
            Color::rgb(1.0, 1.0, 1.0)
        };
        page.fill_rect(54.0, y - height + 14.0, 504.0, height, fill);
        page.stroke_rect(
            54.0,
            y - height + 14.0,
            504.0,
            height,
            Color::rgb(0.82, 0.86, 0.90),
            0.5,
        );
        page.circle_number(66.0, y - 6.0, (index + 1).to_string().as_str());
        page.text_bold(88.0, y + 2.0, 10.0, &event.title);
        page.text(88.0, y - 12.0, 7.5, &event.line_one);
        page.text(88.0, y - 25.0, 7.5, &event.line_two);
        page.text(88.0, y - 38.0, 7.5, &event.line_three);
        y -= height + 8.0;
        if y < CONTENT_BOTTOM + 66.0 {
            break;
        }
    }

    if events.len() > 8 {
        page.text(
            54.0,
            76.0,
            8.5,
            &format!(
                "Additional exported timeline records omitted from this visual summary: {}",
                events.len() - 8
            ),
        );
    }

    pdf.add_page(page);
    Ok(())
}

fn render_policy_evidence(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 3, "Policy Evidence");

    let policy_path = data
        .manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "axis.policy")
        .map(|artifact| artifact.path.clone())
        .unwrap_or_else(|| "policy/<missing>".to_string());
    let fields = vec![
        ("Policy ID", data.manifest.policy.policy_id.clone()),
        (
            "Policy Version",
            data.manifest.policy.policy_version.clone(),
        ),
        ("Policy SHA256", data.manifest.policy.policy_sha256.clone()),
        (
            "Policy Manifest SHA256",
            data.manifest.policy.manifest_sha256.clone(),
        ),
        ("Policy Artifact Path", policy_path),
    ];
    draw_large_fields(&mut page, 54.0, CONTENT_TOP - 36.0, &fields);

    page.fill_rect(54.0, 184.0, 504.0, 84.0, Color::rgb(0.95, 0.97, 1.0));
    page.stroke_rect(54.0, 184.0, 504.0, 84.0, Color::rgb(0.47, 0.55, 0.67), 0.8);
    page.text_bold(70.0, 238.0, 11.0, "Why This Matters");
    draw_wrapped(
        &mut page,
        70.0,
        220.0,
        472.0,
        9.5,
        "The policy hash identifies the exact ruleset AXIS used when making the decision. If the policy changes, the hash changes.",
        FontStyle::Regular,
        Color::rgb(0.12, 0.16, 0.22),
    );

    pdf.add_page(page);
    Ok(())
}

fn render_audit_chain(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 4, "Audit Chain Evidence");

    let status = if data.chain_report.chain_verified {
        "true"
    } else {
        "false"
    };
    let fields = vec![
        ("Event Count", data.chain_report.event_count.to_string()),
        (
            "First Event Hash",
            opt_value(data.chain_report.first_event_hash.as_deref()),
        ),
        (
            "Last Event Hash",
            opt_value(data.chain_report.last_event_hash.as_deref()),
        ),
        ("Chain Verified", status.to_string()),
        (
            "Verification Report Path",
            "verification/chain-verification-report.json".to_string(),
        ),
        (
            "Failure Count",
            data.chain_report.failures.len().to_string(),
        ),
    ];
    draw_large_fields(&mut page, 54.0, CONTENT_TOP - 36.0, &fields);

    let (fill, stroke, label) = if data.chain_report.chain_verified {
        (
            Color::rgb(0.90, 0.97, 0.93),
            Color::rgb(0.08, 0.40, 0.20),
            "CHAIN VERIFIED",
        )
    } else {
        (
            Color::rgb(0.99, 0.90, 0.90),
            Color::rgb(0.62, 0.08, 0.08),
            "FAILED",
        )
    };
    page.fill_rect(54.0, 226.0, 504.0, 44.0, fill);
    page.stroke_rect(54.0, 226.0, 504.0, 44.0, stroke, 0.8);
    page.text_bold_colored(70.0, 251.0, 11.0, label, stroke);

    draw_wrapped(
        &mut page,
        70.0,
        202.0,
        472.0,
        9.2,
        "AXIS links audit events using previous_hash and event_hash. If an event is modified, deleted, or reordered, verification fails.",
        FontStyle::Regular,
        Color::rgb(0.12, 0.16, 0.22),
    );

    if !data.chain_report.failures.is_empty() {
        let mut y = 146.0;
        page.text_bold_colored(
            70.0,
            y,
            10.0,
            "Failure Reasons",
            Color::rgb(0.62, 0.08, 0.08),
        );
        y -= 16.0;
        for failure in data.chain_report.failures.iter().take(5) {
            let text = format!("{}: {}", failure.code, failure.message);
            y = draw_wrapped(
                &mut page,
                70.0,
                y,
                472.0,
                8.5,
                &text,
                FontStyle::Regular,
                Color::rgb(0.30, 0.05, 0.05),
            ) - 4.0;
        }
    }

    pdf.add_page(page);
    Ok(())
}

fn render_approval_lifecycle(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 5, "Approval Lifecycle Evidence");

    let fields = vec![
        (
            "Approval Count",
            data.approval_report.approval_count.to_string(),
        ),
        (
            "Executed Count",
            data.approval_report.executed_count.to_string(),
        ),
        (
            "Rejected Count",
            data.approval_report.rejected_count.to_string(),
        ),
        (
            "Expired Count",
            data.approval_report.expired_count.to_string(),
        ),
        (
            "Manual Review Count",
            data.approval_report.manual_review_count.to_string(),
        ),
        (
            "Replay Detected Count",
            data.approval_report.replay_detected_count.to_string(),
        ),
        (
            "At-most-once Verification",
            bool_status(data.approval_report.at_most_once_verified),
        ),
    ];
    draw_field_grid(&mut page, 54.0, CONTENT_TOP - 34.0, &fields);

    page.text_bold(54.0, 438.0, 11.0, "Approval Records");
    let mut y = 414.0;
    if data.approvals.is_empty() {
        page.text(
            54.0,
            y,
            9.0,
            "No approval records were included in this export.",
        );
    }
    for (index, approval) in data.approvals.iter().take(4).enumerate() {
        let height = 70.0;
        let fill = if index % 2 == 0 {
            Color::rgb(0.97, 0.98, 0.99)
        } else {
            Color::rgb(1.0, 1.0, 1.0)
        };
        page.fill_rect(54.0, y - height + 14.0, 504.0, height, fill);
        page.stroke_rect(
            54.0,
            y - height + 14.0,
            504.0,
            height,
            Color::rgb(0.82, 0.86, 0.90),
            0.5,
        );
        page.text_bold(
            66.0,
            y,
            8.7,
            &format!(
                "{} | status={} | actor={} | actor_type={}",
                field(approval, "approval_id"),
                field(approval, "status"),
                redact_sensitive(&field(approval, "actor")),
                field(approval, "actor_type")
            ),
        );
        page.text(
            66.0,
            y - 14.0,
            7.4,
            &format!(
                "tenant={} | env={} | sql_fingerprint={}",
                field(approval, "tenant"),
                field(approval, "env"),
                field(approval, "sql_fingerprint")
            ),
        );
        page.text(
            66.0,
            y - 27.0,
            7.4,
            &format!(
                "reason={} | matched_rule={} | execution_status={}",
                field(approval, "reason"),
                field(approval, "matched_rule"),
                field(approval, "execution_status")
            ),
        );
        page.text(
            66.0,
            y - 40.0,
            7.4,
            &format!(
                "created_at={} | resolved_at={} | executed_at={}",
                field(approval, "created_at"),
                field(approval, "resolved_at"),
                field(approval, "executed_at")
            ),
        );
        y -= height + 8.0;
    }
    if data.approvals.len() > 4 {
        page.text(
            54.0,
            104.0,
            8.5,
            &format!(
                "Additional approval records omitted from this visual summary: {}",
                data.approvals.len() - 4
            ),
        );
    }

    page.fill_rect(54.0, 72.0, 504.0, 32.0, Color::rgb(0.95, 0.97, 1.0));
    page.stroke_rect(54.0, 72.0, 504.0, 32.0, Color::rgb(0.47, 0.55, 0.67), 0.6);
    page.text_bold(
        66.0,
        90.0,
        9.0,
        "Approval is not a paused connection. It is a durable, scoped, expiring, single-use execution authorization.",
    );

    pdf.add_page(page);
    Ok(())
}

fn render_artifact_integrity(pdf: &mut PdfBuilder, data: &SummaryData) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 6, "Artifact Integrity");

    page.text(
        54.0,
        CONTENT_TOP - 34.0,
        9.0,
        "Every manifest artifact is hashed. Status is INCLUDED when the artifact exists and its SHA-256 matches the manifest.",
    );
    let columns = [
        ("Path", 190.0),
        ("Type", 150.0),
        ("SHA256 short value", 106.0),
        ("Status", 58.0),
    ];
    let mut y = CONTENT_TOP - 66.0;
    draw_table_header(&mut page, 54.0, y, &columns);
    y -= 22.0;

    for (index, row) in data.artifact_rows.iter().take(20).enumerate() {
        let fill = if index % 2 == 0 {
            Color::rgb(0.97, 0.98, 0.99)
        } else {
            Color::rgb(1.0, 1.0, 1.0)
        };
        page.fill_rect(54.0, y - 6.0, 504.0, 20.0, fill);
        page.stroke_rect(
            54.0,
            y - 6.0,
            504.0,
            20.0,
            Color::rgb(0.86, 0.88, 0.91),
            0.3,
        );
        let values = [
            shorten_for_width(&row.path, columns[0].1 - 8.0, 7.0),
            shorten_for_width(&row.artifact_type, columns[1].1 - 8.0, 7.0),
            short_hash(&row.sha256),
            row.status.clone(),
        ];
        draw_table_row(&mut page, 54.0, y, &columns, &values, 7.0);
        y -= 20.0;
        if y < CONTENT_BOTTOM + 20.0 {
            break;
        }
    }

    if data.artifact_rows.len() > 20 {
        page.text(
            54.0,
            72.0,
            8.5,
            &format!(
                "Additional artifacts omitted from this visual summary: {}",
                data.artifact_rows.len() - 20
            ),
        );
    }
    page.text(
        54.0,
        54.0,
        7.0,
        "For AXIS_EVIDENCE_SUMMARY.pdf, the final SHA-256 is recorded in the manifest because embedding it in the PDF would change the PDF hash.",
    );

    pdf.add_page(page);
    Ok(())
}

fn render_verification_instructions(
    pdf: &mut PdfBuilder,
    data: &SummaryData,
) -> anyhow::Result<()> {
    let mut page = PdfPage::new();
    draw_report_header(&mut page, data, 7, "Verification Instructions");

    let mut y = CONTENT_TOP - 38.0;
    page.text_bold(54.0, y, 12.0, "Offline Verification");
    y -= 28.0;
    draw_wrapped(
        &mut page,
        54.0,
        y,
        504.0,
        9.5,
        "The PDF is a summary. The manifest and hashes are the source of truth. The package can be verified offline. A modified artifact must fail verification.",
        FontStyle::Regular,
        Color::rgb(0.12, 0.16, 0.22),
    );

    y -= 62.0;
    draw_code_box(
        &mut page,
        54.0,
        y,
        "python scripts\\axis_evidence_bundle_verify.py --bundle <package.zip>",
    );

    y -= 82.0;
    page.text_bold(54.0, y, 11.0, "Signed Packages");
    y -= 24.0;
    draw_code_box(
        &mut page,
        54.0,
        y,
        "python scripts\\axis_evidence_bundle_verify.py --bundle <package.zip> --require-signature --public-key-b64 <PUBLIC_KEY>",
    );

    y -= 96.0;
    let bullets = [
        "AXIS_EVIDENCE_SUMMARY.pdf helps auditors understand the package quickly.",
        "axis-evidence-manifest.v1.json lists every artifact and its SHA-256.",
        "axis-evidence-manifest.v1.sig verifies the manifest when signing is enabled.",
        "verification reports prove the exported audit chain and approval lifecycle checks.",
        "ZIP proves. PDF explains. Manifest verifies.",
    ];
    for bullet in bullets {
        page.text_bold(66.0, y, 9.2, "-");
        y = draw_wrapped(
            &mut page,
            82.0,
            y,
            456.0,
            9.2,
            bullet,
            FontStyle::Regular,
            Color::rgb(0.12, 0.16, 0.22),
        ) - 8.0;
    }

    pdf.add_page(page);
    Ok(())
}

#[derive(Debug)]
struct TimelineEvent {
    title: String,
    line_one: String,
    line_two: String,
    line_three: String,
}

fn timeline_events(data: &SummaryData) -> Vec<TimelineEvent> {
    let mut items = Vec::new();
    for event in &data.audit_events {
        let event_type = field(event, "event_type");
        let title = timeline_title(&event_type);
        let classification = classification_label(event.get("classification"));
        items.push(TimelineEvent {
            title,
            line_one: format!(
                "actor={} | actor_type={} | tenant={} | env={}",
                redact_sensitive(&field(event, "actor")),
                field(event, "actor_type"),
                field(event, "tenant"),
                field(event, "env")
            ),
            line_two: format!(
                "sql_fingerprint={} | classification={} | decision={} | execution_status={}",
                field(event, "sql_fingerprint"),
                classification,
                field(event, "decision"),
                field(event, "execution_status")
            ),
            line_three: format!(
                "approval_id={} | reason={} | matched_rule={} | audit_event_id={}",
                field(event, "approval_id"),
                field(event, "reason"),
                field(event, "matched_rule"),
                field(event, "event_id")
            ),
        });
    }

    for approval in &data.approvals {
        if !items
            .iter()
            .any(|item| item.line_three.contains(&field(approval, "approval_id")))
        {
            items.push(TimelineEvent {
                title: "Approval record included".to_string(),
                line_one: format!(
                    "actor={} | actor_type={} | tenant={} | env={}",
                    redact_sensitive(&field(approval, "actor")),
                    field(approval, "actor_type"),
                    field(approval, "tenant"),
                    field(approval, "env")
                ),
                line_two: format!(
                    "sql_fingerprint={} | classification={} | decision=REQUIRE_APPROVAL | execution_status={}",
                    field(approval, "sql_fingerprint"),
                    classification_label(approval.get("classification")),
                    field(approval, "execution_status")
                ),
                line_three: format!(
                    "approval_id={} | reason={} | matched_rule={} | audit_event_id={}",
                    field(approval, "approval_id"),
                    field(approval, "reason"),
                    field(approval, "matched_rule"),
                    field(approval, "created_audit_event_id")
                ),
            });
        }
    }

    items.push(TimelineEvent {
        title: "Evidence package was exported".to_string(),
        line_one: format!(
            "actor={} | actor_type=exporter | tenant={} | env={}",
            redact_sensitive(&value_at(&data.export_metadata, &["exported_by"])),
            data.manifest.tenant,
            data.manifest.environment
        ),
        line_two: "sql_fingerprint=n/a | classification=n/a | decision=n/a | execution_status=n/a"
            .to_string(),
        line_three:
            "approval_id=n/a | reason=evidence_export | matched_rule=n/a | audit_event_id=n/a"
                .to_string(),
    });

    items
}

fn timeline_title(event_type: &str) -> String {
    match event_type {
        "request_received" => "Actor submitted request",
        "decision_made" => "Policy decision created",
        "approval_requested" | "approval_created" => "Approval was required",
        "approval_resolved" | "approval_resolved_approved" => "Approval was resolved",
        "approval_resolved_rejected" => "Approval was rejected",
        "approval_execution_attempted" => "Approved execution was attempted",
        "approval_execution_succeeded" | "execution_succeeded" | "query_executed" => {
            "SQL execution succeeded"
        }
        "approval_execution_failed" | "execution_failed" => "SQL execution failed",
        "query_blocked" => "SQL was blocked",
        "response_sent" => "Audit evidence was written",
        other => other,
    }
    .to_string()
}

fn classification_label(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return "n/a".to_string();
    };
    let Some(object) = value.as_object() else {
        return scalar_value(value);
    };
    let operation = object
        .get("operation")
        .map(scalar_value)
        .unwrap_or_else(|| "n/a".to_string());
    let query_type = object
        .get("query_type")
        .map(scalar_value)
        .unwrap_or_else(|| "n/a".to_string());
    let scope = object
        .get("scope")
        .map(scalar_value)
        .unwrap_or_else(|| "n/a".to_string());
    format!("{query_type}/{operation}/{scope}")
}

fn draw_report_header(page: &mut PdfPage, data: &SummaryData, page_number: usize, section: &str) {
    page.fill_rect(
        0.0,
        PAGE_HEIGHT - 42.0,
        PAGE_WIDTH,
        42.0,
        Color::rgb(0.10, 0.15, 0.22),
    );
    page.text_bold_colored(
        46.0,
        PAGE_HEIGHT - 27.0,
        10.5,
        "AXIS Evidence Package v1",
        Color::white(),
    );
    page.text_colored(
        434.0,
        PAGE_HEIGHT - 27.0,
        8.5,
        section,
        Color::rgb(0.84, 0.89, 0.96),
    );
    page.stroke_line(
        46.0,
        PAGE_HEIGHT - 50.0,
        566.0,
        PAGE_HEIGHT - 50.0,
        Color::rgb(0.78, 0.82, 0.88),
        0.6,
    );
    page.text_colored(
        46.0,
        32.0,
        7.5,
        &format!("package_id={}", short_package_id(&data.manifest.package_id)),
        Color::rgb(0.40, 0.45, 0.52),
    );
    page.text_colored(
        520.0,
        32.0,
        7.5,
        &format!("Page {}", page_number),
        Color::rgb(0.40, 0.45, 0.52),
    );
}

fn draw_field_grid(page: &mut PdfPage, x: f32, y: f32, fields: &[(&str, String)]) {
    let col_w = 252.0;
    let row_h = 42.0;
    for (index, (label, value)) in fields.iter().enumerate() {
        let col = index % 2;
        let row = index / 2;
        let cell_x = x + col as f32 * (col_w + 14.0);
        let cell_y = y - row as f32 * row_h;
        page.fill_rect(
            cell_x,
            cell_y - 26.0,
            col_w,
            34.0,
            Color::rgb(0.97, 0.98, 0.99),
        );
        page.stroke_rect(
            cell_x,
            cell_y - 26.0,
            col_w,
            34.0,
            Color::rgb(0.86, 0.88, 0.91),
            0.4,
        );
        page.text_colored(
            cell_x + 8.0,
            cell_y - 2.0,
            7.2,
            label,
            Color::rgb(0.42, 0.47, 0.55),
        );
        page.text_bold(
            cell_x + 8.0,
            cell_y - 16.0,
            8.5,
            &shorten_for_width(&redact_sensitive(value), col_w - 16.0, 8.5),
        );
    }
}

fn draw_large_fields(page: &mut PdfPage, x: f32, y: f32, fields: &[(&str, String)]) {
    let mut current_y = y;
    for (label, value) in fields {
        page.text_colored(x, current_y, 8.0, label, Color::rgb(0.42, 0.47, 0.55));
        current_y -= 15.0;
        current_y = draw_wrapped(
            page,
            x,
            current_y,
            504.0,
            9.5,
            &redact_sensitive(value),
            FontStyle::Bold,
            Color::rgb(0.10, 0.15, 0.22),
        ) - 18.0;
    }
}

fn draw_table_header(page: &mut PdfPage, x: f32, y: f32, columns: &[(&str, f32)]) {
    page.fill_rect(
        x,
        y - 6.0,
        columns.iter().map(|(_, w)| *w).sum(),
        22.0,
        Color::rgb(0.18, 0.25, 0.34),
    );
    let mut cx = x;
    for (label, width) in columns {
        page.text_bold_colored(cx + 5.0, y + 2.0, 7.5, label, Color::white());
        cx += *width;
    }
}

fn draw_table_row(
    page: &mut PdfPage,
    x: f32,
    y: f32,
    columns: &[(&str, f32)],
    values: &[String],
    size: f32,
) {
    let mut cx = x;
    for ((_, width), value) in columns.iter().zip(values.iter()) {
        page.text(
            cx + 5.0,
            y,
            size,
            &shorten_for_width(value, width - 10.0, size),
        );
        cx += *width;
    }
}

fn draw_code_box(page: &mut PdfPage, x: f32, y: f32, text: &str) {
    page.fill_rect(x, y - 28.0, 504.0, 46.0, Color::rgb(0.08, 0.11, 0.16));
    page.stroke_rect(x, y - 28.0, 504.0, 46.0, Color::rgb(0.22, 0.30, 0.40), 0.8);
    page.text_colored(
        x + 14.0,
        y - 3.0,
        8.0,
        &shorten_for_width(text, 476.0, 8.0),
        Color::rgb(0.92, 0.96, 1.0),
    );
}

#[derive(Debug, Clone, Copy)]
enum FontStyle {
    Regular,
    Bold,
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing protocol/audit helper preserves explicit security context; refactor deferred to avoid behavioral drift during Round 6"
)]
fn draw_wrapped(
    page: &mut PdfPage,
    x: f32,
    y: f32,
    width: f32,
    size: f32,
    text: &str,
    style: FontStyle,
    color: Color,
) -> f32 {
    let max_chars = (width / (size * 0.53)).max(12.0) as usize;
    let lines = wrap_text(&redact_sensitive(text), max_chars);
    let mut current_y = y;
    for line in lines {
        match style {
            FontStyle::Regular => page.text_colored(x, current_y, size, &line, color),
            FontStyle::Bold => page.text_bold_colored(x, current_y, size, &line, color),
        }
        current_y -= size + 3.0;
    }
    current_y
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for token in text.split_whitespace() {
        if token.len() > max_chars {
            if !current.is_empty() {
                lines.push(current.clone());
                current.clear();
            }
            for chunk in token.as_bytes().chunks(max_chars) {
                lines.push(String::from_utf8_lossy(chunk).to_string());
            }
            continue;
        }
        if current.is_empty() {
            current.push_str(token);
        } else if current.len() + token.len() < max_chars {
            current.push(' ');
            current.push_str(token);
        } else {
            lines.push(current.clone());
            current.clear();
            current.push_str(token);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn shorten_for_width(text: &str, width: f32, size: f32) -> String {
    let text = redact_sensitive(text);
    let max_chars = (width / (size * 0.53)).max(4.0) as usize;
    if text.chars().count() <= max_chars {
        return text;
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut output: String = text.chars().take(max_chars - 3).collect();
    output.push_str("...");
    output
}

fn short_hash(value: &str) -> String {
    if value.len() >= 16 && value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        format!("{}...{}", &value[..12], &value[value.len() - 4..])
    } else {
        value.to_string()
    }
}

fn short_package_id(value: &str) -> String {
    if value.len() > 18 {
        value.chars().take(18).collect()
    } else {
        value.to_string()
    }
}

fn bool_status(value: bool) -> String {
    if value {
        "verified".to_string()
    } else {
        "failed".to_string()
    }
}

fn signature_mode(manifest: &EvidenceManifest) -> String {
    let algorithm = manifest
        .signature
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if algorithm == "none" {
        "Unsigned Test Package".to_string()
    } else if algorithm == "ed25519" {
        "Ed25519 Signed".to_string()
    } else {
        algorithm.to_string()
    }
}

fn signature_is_signed(manifest: &EvidenceManifest) -> bool {
    manifest
        .signature
        .get("signed")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            manifest
                .signature
                .get("algorithm")
                .and_then(Value::as_str)
                .is_some_and(|algorithm| algorithm != "none")
        })
}

fn signature_field(manifest: &EvidenceManifest, key: &str) -> String {
    manifest
        .signature
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("n/a")
        .to_string()
}

fn opt_value(value: Option<&str>) -> String {
    value
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("n/a")
        .to_string()
}

fn field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .map(scalar_value)
        .unwrap_or_else(|| "n/a".to_string())
}

fn value_at(value: &Value, path: &[&str]) -> String {
    let mut current = value;
    for key in path {
        let Some(next) = current.get(*key) else {
            return "n/a".to_string();
        };
        current = next;
    }
    scalar_value(current)
}

fn scalar_value(value: &Value) -> String {
    match value {
        Value::Null => "n/a".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => value.clone(),
        Value::Array(values) => values
            .iter()
            .map(scalar_value)
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => serde_json::to_string(value).unwrap_or_else(|_| "n/a".to_string()),
    }
}

fn redact_sensitive(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    if looks_like_email(value) {
        return "[redacted-email]".to_string();
    }
    if lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("access_token")
        || lower.contains("secret")
        || lower.contains("private key")
    {
        return "[redacted-sensitive-value]".to_string();
    }
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            }
        })
        .collect()
}

fn looks_like_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.contains(' ') || !trimmed.contains('@') {
        return false;
    }
    let mut parts = trimmed.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    parts.next().is_none()
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

#[derive(Debug, Clone, Copy)]
struct Color(f32, f32, f32);

impl Color {
    fn rgb(r: f32, g: f32, b: f32) -> Self {
        Self(r, g, b)
    }

    fn white() -> Self {
        Self(1.0, 1.0, 1.0)
    }
}

struct PdfPage {
    commands: String,
}

impl PdfPage {
    fn new() -> Self {
        Self {
            commands: String::new(),
        }
    }

    fn text(&mut self, x: f32, y: f32, size: f32, text: &str) {
        self.text_colored(x, y, size, text, Color::rgb(0.10, 0.15, 0.22));
    }

    fn text_bold(&mut self, x: f32, y: f32, size: f32, text: &str) {
        self.text_bold_colored(x, y, size, text, Color::rgb(0.10, 0.15, 0.22));
    }

    fn text_colored(&mut self, x: f32, y: f32, size: f32, text: &str, color: Color) {
        self.set_fill(color);
        self.commands.push_str(&format!(
            "BT /F1 {:.2} Tf 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET\n",
            size,
            x,
            y,
            escape_pdf_text(text)
        ));
    }

    fn text_bold_colored(&mut self, x: f32, y: f32, size: f32, text: &str, color: Color) {
        self.set_fill(color);
        self.commands.push_str(&format!(
            "BT /F2 {:.2} Tf 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET\n",
            size,
            x,
            y,
            escape_pdf_text(text)
        ));
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Color) {
        self.set_fill(color);
        self.commands
            .push_str(&format!("{:.2} {:.2} {:.2} {:.2} re f\n", x, y, w, h));
    }

    fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Color, width: f32) {
        self.set_stroke(color);
        self.commands.push_str(&format!("{:.2} w\n", width));
        self.commands
            .push_str(&format!("{:.2} {:.2} {:.2} {:.2} re S\n", x, y, w, h));
    }

    fn stroke_line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, color: Color, width: f32) {
        self.set_stroke(color);
        self.commands.push_str(&format!(
            "{:.2} w {:.2} {:.2} m {:.2} {:.2} l S\n",
            width, x1, y1, x2, y2
        ));
    }

    fn circle_number(&mut self, x: f32, y: f32, number: &str) {
        self.fill_rect(x - 10.0, y - 8.0, 18.0, 18.0, Color::rgb(0.18, 0.25, 0.34));
        self.text_bold_colored(x - 3.2, y - 2.0, 8.0, number, Color::white());
    }

    fn set_fill(&mut self, color: Color) {
        self.commands.push_str(&format!(
            "{:.3} {:.3} {:.3} rg\n",
            color.0, color.1, color.2
        ));
    }

    fn set_stroke(&mut self, color: Color) {
        self.commands.push_str(&format!(
            "{:.3} {:.3} {:.3} RG\n",
            color.0, color.1, color.2
        ));
    }
}

struct PdfBuilder {
    pages: Vec<PdfPage>,
}

impl PdfBuilder {
    fn new() -> Self {
        Self { pages: Vec::new() }
    }

    fn add_page(&mut self, page: PdfPage) {
        self.pages.push(page);
    }

    fn finish(self) -> anyhow::Result<Vec<u8>> {
        if self.pages.is_empty() {
            bail!("summary_pdf_no_pages");
        }

        let page_count = self.pages.len();
        let catalog_id = 1usize;
        let pages_id = 2usize;
        let font_regular_id = 3usize;
        let font_bold_id = 4usize;
        let mut objects = vec![
            format!("<< /Type /Catalog /Pages {} 0 R >>", pages_id),
            String::new(),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_string(),
        ];

        let first_page_id = objects.len() + 1;
        let mut page_ids = Vec::new();
        for (index, page) in self.pages.into_iter().enumerate() {
            let page_id = first_page_id + index * 2;
            let content_id = page_id + 1;
            page_ids.push(page_id);
            objects.push(format!(
                "<< /Type /Page /Parent {} 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 {} 0 R /F2 {} 0 R >> >> /Contents {} 0 R >>",
                pages_id, PAGE_WIDTH, PAGE_HEIGHT, font_regular_id, font_bold_id, content_id
            ));
            let content = page.commands;
            objects.push(format!(
                "<< /Length {} >>\nstream\n{}endstream",
                content.len(),
                content
            ));
        }

        let kids = page_ids
            .iter()
            .map(|id| format!("{id} 0 R"))
            .collect::<Vec<_>>()
            .join(" ");
        objects[pages_id - 1] =
            format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids, page_count);

        let mut output = Vec::new();
        output.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets = Vec::with_capacity(objects.len() + 1);
        offsets.push(0usize);
        for (index, object) in objects.iter().enumerate() {
            offsets.push(output.len());
            output
                .extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, object).as_bytes());
        }
        let xref_offset = output.len();
        output.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        output.extend_from_slice(b"0000000000 65535 f \n");
        for offset in offsets.iter().skip(1) {
            output.extend_from_slice(format!("{:010} 00000 n \n", offset).as_bytes());
        }
        output.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {} 0 R >>\nstartxref\n{}\n%%EOF\n",
                objects.len() + 1,
                catalog_id,
                xref_offset
            )
            .as_bytes(),
        );
        Ok(output)
    }
}

fn escape_pdf_text(text: &str) -> String {
    let mut output = String::new();
    for ch in redact_sensitive(text).chars() {
        match ch {
            '\\' => output.push_str("\\\\"),
            '(' => output.push_str("\\("),
            ')' => output.push_str("\\)"),
            '\r' | '\n' | '\t' => output.push(' '),
            ch if ch.is_ascii_graphic() || ch == ' ' => output.push(ch),
            _ => output.push('?'),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::evidence_package::{
        EvidenceManifestApprovals, EvidenceManifestAuditChain, EvidenceManifestPolicy,
        EvidenceTimeRange, EVIDENCE_PACKAGE_SCHEMA,
    };
    use serde_json::json;

    #[test]
    fn render_pdf_contains_plain_summary_fields() {
        let manifest = EvidenceManifest {
            schema: EVIDENCE_PACKAGE_SCHEMA.to_string(),
            package_id: "axis-ep-test-package".to_string(),
            exported_at: "2026-05-18T00:00:00Z".to_string(),
            axis_version: "0.1.0".to_string(),
            environment: "production".to_string(),
            tenant: "acme_corp".to_string(),
            redaction_mode: "redacted".to_string(),
            time_range: EvidenceTimeRange {
                from: "2026-01-01T00:00:00Z".to_string(),
                to: "2030-01-01T00:00:00Z".to_string(),
            },
            policy: EvidenceManifestPolicy {
                policy_id: "prod_safety_baseline".to_string(),
                policy_version: "1.0.0".to_string(),
                policy_sha256: "a".repeat(64),
                manifest_sha256: "b".repeat(64),
            },
            audit_chain: EvidenceManifestAuditChain {
                first_event_hash: Some("c".repeat(64)),
                last_event_hash: Some("d".repeat(64)),
                event_count: 1,
                chain_verified: true,
            },
            approvals: EvidenceManifestApprovals {
                approval_count: 0,
                ..EvidenceManifestApprovals::default()
            },
            artifacts: vec![EvidenceArtifact {
                path: SUMMARY_PDF_FILE.to_string(),
                sha256: "see final manifest".to_string(),
                artifact_type: "axis.evidence.summary_pdf".to_string(),
            }],
            signature: json!({"algorithm": "none", "signature_file": "axis-evidence-manifest.v1.sig"}),
        };
        let data = SummaryData {
            manifest,
            chain_report: ChainVerificationReport {
                schema: "axis.verification.audit_chain.v1".to_string(),
                verified_at: "2026-05-18T00:00:00Z".to_string(),
                time_range: EvidenceTimeRange {
                    from: "2026-01-01T00:00:00Z".to_string(),
                    to: "2030-01-01T00:00:00Z".to_string(),
                },
                event_count: 1,
                chain_verified: true,
                first_event_id: None,
                last_event_id: None,
                first_event_hash: Some("c".repeat(64)),
                last_event_hash: Some("d".repeat(64)),
                failures: vec![],
            },
            approval_report: ApprovalVerificationReport {
                schema: "axis.verification.approvals.v1".to_string(),
                verified_at: "2026-05-18T00:00:00Z".to_string(),
                approval_count: 0,
                executed_count: 0,
                rejected_count: 0,
                expired_count: 0,
                manual_review_count: 0,
                replay_detected_count: 0,
                at_most_once_verified: true,
                concurrent_retry_prevention_evidence: None,
                failures: vec![],
            },
            export_metadata: json!({"exported_by": "unit-test"}),
            audit_events: vec![json!({
                "event_type": "decision_made",
                "actor": "actor",
                "actor_type": "human",
                "tenant": "acme_corp",
                "env": "production",
                "sql_fingerprint": "fingerprint",
                "decision": "ALLOW",
                "event_id": "event-1"
            })],
            approvals: vec![],
            artifact_rows: vec![ArtifactRow {
                path: SUMMARY_PDF_FILE.to_string(),
                artifact_type: "axis.evidence.summary_pdf".to_string(),
                sha256: "see final manifest".to_string(),
                status: "INCLUDED".to_string(),
            }],
            verdict: EvidenceVerdict::UnsignedTestPackage,
            warnings: vec!["Package is unsigned.".to_string()],
            hard_failures: vec![],
        };

        let bytes = render_summary_pdf(&data).expect("render pdf");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("AXIS Evidence Summary Report"));
        assert!(text.contains("axis-ep-test-package"));
        assert!(text.contains("acme_corp"));
        assert!(text.contains("production"));
        assert!(text.contains("prod_safety_baseline"));
        assert!(text.contains(&"a".repeat(64)));
        assert!(text.contains("This package is unsigned."));
    }

    #[test]
    fn verdict_does_not_fully_verify_unsigned_packages() {
        let mut manifest = EvidenceManifest {
            schema: EVIDENCE_PACKAGE_SCHEMA.to_string(),
            package_id: "pkg".to_string(),
            exported_at: "2026-05-18T00:00:00Z".to_string(),
            axis_version: "0.1.0".to_string(),
            environment: "prod".to_string(),
            tenant: "tenant".to_string(),
            redaction_mode: "redacted".to_string(),
            time_range: EvidenceTimeRange {
                from: "2026-05-18T00:00:00Z".to_string(),
                to: "2026-05-18T01:00:00Z".to_string(),
            },
            policy: EvidenceManifestPolicy {
                policy_id: "policy".to_string(),
                policy_version: "1".to_string(),
                policy_sha256: "a".repeat(64),
                manifest_sha256: "b".repeat(64),
            },
            audit_chain: EvidenceManifestAuditChain {
                first_event_hash: None,
                last_event_hash: None,
                event_count: 0,
                chain_verified: true,
            },
            approvals: EvidenceManifestApprovals::default(),
            artifacts: vec![EvidenceArtifact {
                path: "policy/policy.json".to_string(),
                sha256: "a".repeat(64),
                artifact_type: "axis.policy".to_string(),
            }],
            signature: json!({"algorithm": "none"}),
        };
        let chain = ChainVerificationReport {
            schema: "axis.verification.audit_chain.v1".to_string(),
            verified_at: "2026-05-18T00:00:00Z".to_string(),
            time_range: manifest.time_range.clone(),
            event_count: 0,
            chain_verified: true,
            first_event_id: None,
            last_event_id: None,
            first_event_hash: None,
            last_event_hash: None,
            failures: vec![],
        };
        let approval = ApprovalVerificationReport {
            schema: "axis.verification.approvals.v1".to_string(),
            verified_at: "2026-05-18T00:00:00Z".to_string(),
            approval_count: 0,
            executed_count: 0,
            rejected_count: 0,
            expired_count: 0,
            manual_review_count: 0,
            replay_detected_count: 0,
            at_most_once_verified: true,
            concurrent_retry_prevention_evidence: None,
            failures: vec![],
        };
        let rows = vec![ArtifactRow {
            path: "policy/policy.json".to_string(),
            artifact_type: "axis.policy".to_string(),
            sha256: "a".repeat(64),
            status: "INCLUDED".to_string(),
        }];
        let (verdict, _, failures) = classify_verdict(&manifest, &chain, &approval, &rows);
        assert_eq!(verdict, EvidenceVerdict::UnsignedTestPackage);
        assert!(failures.is_empty());

        manifest.signature = json!({"algorithm": "ed25519"});
        let (verdict, _, failures) = classify_verdict(&manifest, &chain, &approval, &rows);
        assert_eq!(verdict, EvidenceVerdict::Verified);
        assert!(failures.is_empty());
    }
}
