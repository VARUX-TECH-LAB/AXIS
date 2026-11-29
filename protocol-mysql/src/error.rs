//! MySQL ERR packet synthesis (Part 08 §27)
//! Three error classes: AXIS protocol/policy rejection, upstream auth failure, upstream SQL failure
//! For Phase B, we synthesize AXIS policy rejections.

use crate::framing::encode_packet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxisErrorClass {
    PolicyBlock,
    ApprovalRequired,
    UnsupportedCommand,
}

pub fn mysql_error_code_for_class(class: AxisErrorClass) -> u16 {
    match class {
        AxisErrorClass::PolicyBlock => 1142, // ER_TABLEACCESS_DENIED
        AxisErrorClass::ApprovalRequired => 1223, // ER_CANT_EXECUTE_WITH_READLOCK alternative, use 1223
        AxisErrorClass::UnsupportedCommand => 1047, // ER_UNKNOWN_COM_ERROR
    }
}

pub fn sql_state_for_class(class: AxisErrorClass) -> &'static str {
    match class {
        AxisErrorClass::PolicyBlock => "42000",
        AxisErrorClass::ApprovalRequired => "HY000",
        AxisErrorClass::UnsupportedCommand => "HY000",
    }
}

pub fn reason_code_for_class(class: AxisErrorClass) -> &'static str {
    match class {
        AxisErrorClass::PolicyBlock => "MYSQL_POLICY_BLOCK",
        AxisErrorClass::ApprovalRequired => "MYSQL_APPROVAL_REQUIRED",
        AxisErrorClass::UnsupportedCommand => "MYSQL_COMMAND_UNSUPPORTED",
    }
}

/// Encode MySQL ERR packet payload (without header) and then frame with header.
/// Sequence id should be next expected for server->client (typically 1 after client 0)
pub fn encode_err_packet(
    error_code: u16,
    sql_state: &str,
    message: &str,
    sequence_id: u8,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(0xFF);
    payload.extend_from_slice(&error_code.to_le_bytes());
    payload.push(b'#');
    let state_bytes = sql_state.as_bytes();
    assert!(state_bytes.len() == 5, "sql_state must be 5 chars");
    payload.extend_from_slice(state_bytes);
    payload.extend_from_slice(message.as_bytes());
    encode_packet(&payload, sequence_id)
}

pub fn synthesize_policy_block(sequence_id: u8, message: &str) -> Vec<u8> {
    encode_err_packet(
        mysql_error_code_for_class(AxisErrorClass::PolicyBlock),
        sql_state_for_class(AxisErrorClass::PolicyBlock),
        message,
        sequence_id,
    )
}

pub fn synthesize_approval_required(sequence_id: u8, message: &str) -> Vec<u8> {
    encode_err_packet(
        mysql_error_code_for_class(AxisErrorClass::ApprovalRequired),
        sql_state_for_class(AxisErrorClass::ApprovalRequired),
        message,
        sequence_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::FrameDecoder;

    #[test]
    fn err_packet_roundtrip() {
        let pkt = encode_err_packet(1045, "28000", "Access denied", 0);
        let mut dec = FrameDecoder::new(1024 * 1024);
        dec.set_expected_sequence(0);
        let (decoded, _) = dec.decode(&pkt).unwrap().unwrap();
        assert_eq!(decoded.payload[0], 0xFF);
        assert_eq!(decoded.sequence_id, 0);
        // error code little endian
        assert_eq!(decoded.payload[1], 0x15); // 1045 = 0x0415 -> 0x15 0x04
        assert_eq!(decoded.payload[2], 0x04);
        assert_eq!(decoded.payload[3], b'#');
        assert_eq!(&decoded.payload[4..9], b"28000");
        // also test with seq 1 after setting expected
        let pkt2 = encode_err_packet(1045, "28000", "Access denied", 1);
        let mut dec2 = FrameDecoder::new(1024 * 1024);
        dec2.set_expected_sequence(1);
        let (decoded2, _) = dec2.decode(&pkt2).unwrap().unwrap();
        assert_eq!(decoded2.sequence_id, 1);
    }

    #[test]
    fn policy_block_synthetic() {
        let pkt = synthesize_policy_block(1, "SELECT INTO OUTFILE blocked by policy");
        assert!(!pkt.is_empty());
        assert_eq!(pkt[3], 1); // sequence
    }
}
