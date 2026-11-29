use super::abort::{is_reserved_policy_portal, new_fake_policy_portal_name};
use super::messages::{
    build_bind_frame, build_parse_frame, decode_bind_payload, decode_bind_payload_with_limit,
    decode_parse_payload,
};
use super::RESERVED_POLICY_DENY_PORTAL_PREFIX;

#[test]
fn parse_decodes_statement_template_and_type_oids() {
    let frame = build_parse_frame("stmt1", "SELECT * FROM users WHERE id = $1", &[23]);
    let parsed = decode_parse_payload(&frame[5..]).expect("decode parse");

    assert_eq!(parsed.statement_name, "stmt1");
    assert_eq!(parsed.sql_template, "SELECT * FROM users WHERE id = $1");
    assert_eq!(parsed.parameter_type_oids, vec![23]);
}

#[test]
fn bind_decodes_hashes_without_storing_raw_parameter_values() {
    let frame = build_bind_frame("portal1", "stmt1", &[0], &[Some(b"sensitive")], &[0]);
    let bind = decode_bind_payload(&frame[5..]).expect("decode bind");

    assert_eq!(bind.portal_name, "portal1");
    assert_eq!(bind.statement_name, "stmt1");
    assert_eq!(bind.parameter_count, 1);
    assert!(bind.parameters_hash.starts_with("sha256:"));
    assert!(bind.parameter_hashes[0]
        .as_ref()
        .is_some_and(|hash| hash.starts_with("sha256:")));
    let debug = format!("{bind:?}");
    assert!(!debug.contains("sensitive"));
}

#[test]
fn bind_rejects_invalid_parameter_format_code() {
    let frame = build_bind_frame("portal1", "stmt1", &[7], &[Some(b"value")], &[0]);
    let error = decode_bind_payload(&frame[5..]).expect_err("invalid format code");

    assert_eq!(error.reason(), "invalid_bind_parameter_format_code");
}

#[test]
fn bind_rejects_parameter_format_count_mismatch() {
    let frame = build_bind_frame(
        "portal1",
        "stmt1",
        &[0, 0],
        &[Some(b"one"), Some(b"two"), Some(b"three")],
        &[0],
    );
    let error = decode_bind_payload(&frame[5..]).expect_err("format count mismatch");

    assert_eq!(error.reason(), "bind_parameter_format_count_mismatch");
}

#[test]
fn bind_rejects_oversized_aggregate_parameter_payload() {
    let frame = build_bind_frame(
        "portal1",
        "stmt1",
        &[1],
        &[Some(b"1234"), Some(b"5678")],
        &[0],
    );
    let error =
        decode_bind_payload_with_limit(&frame[5..], 7).expect_err("payload exceeds test limit");

    assert_eq!(error.reason(), "bind_parameter_payload_too_large");
}

#[test]
fn bind_rejects_nul_and_invalid_utf8_text_parameters() {
    let nul = build_bind_frame("portal1", "stmt1", &[0], &[Some(b"bad\0text")], &[0]);
    let nul_error = decode_bind_payload(&nul[5..]).expect_err("NUL in text parameter");
    assert_eq!(nul_error.reason(), "invalid_nul_in_text_parameter");

    let invalid = build_bind_frame("portal1", "stmt1", &[0], &[Some(&[0xff, 0xfe])], &[0]);
    let invalid_error = decode_bind_payload(&invalid[5..]).expect_err("invalid UTF-8");
    assert_eq!(invalid_error.reason(), "PARSE_REJECTED_UNTRUSTED_INPUT");
}

#[test]
fn bind_allows_binary_parameters_with_nul_and_non_utf8_bytes() {
    let frame = build_bind_frame("portal1", "stmt1", &[1], &[Some(&[0, 0xff, 0xfe])], &[1]);
    let bind = decode_bind_payload(&frame[5..]).expect("binary parameter");

    assert_eq!(bind.parameter_count, 1);
    assert_eq!(bind.total_parameter_bytes, 3);
}

#[test]
fn fake_policy_portal_names_use_reserved_prefix() {
    let portal = new_fake_policy_portal_name();

    assert!(portal.starts_with(RESERVED_POLICY_DENY_PORTAL_PREFIX));
    assert!(is_reserved_policy_portal(&portal));
}
