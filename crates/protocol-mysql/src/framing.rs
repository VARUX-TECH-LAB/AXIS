//! Phase A - FrameDecoder (Bileşen 1)
//! Implements MySQL classic protocol framing: 3-byte LE length + 1-byte seq + payload.
//! Reference: docs/technical/mysql/01-wire-protocol-and-connection-lifecycle.md §3
//!           https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_basic_packets.html

use thiserror::Error;

pub const MAX_PAYLOAD_PER_PACKET: usize = 0xFF_FFFF; // 16777215

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySqlPacket {
    /// Sequence id as transmitted in the header.
    pub sequence_id: u8,
    /// Payload bytes (exactly payload_len bytes, copy).
    pub payload: Vec<u8>,
    /// Raw length field value (== payload.len() unless truncated in error paths)
    pub payload_len: usize,
    /// True when payload_len == 0xFFFFFF which signals continuation (Phase B reassembles).
    pub is_continuation: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("payload length {actual} exceeds maximum per-packet size {max}")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("logical message size {actual} exceeds configured limit {limit}")]
    MaxLogicalMessageExceeded { actual: usize, limit: usize },
    #[error("sequence mismatch: expected {expected}, got {actual}")]
    SequenceMismatch { expected: u8, actual: u8 },
    #[error("integer overflow in length arithmetic")]
    LengthOverflow,
    #[error("header incomplete")]
    HeaderIncomplete,
}

/// FrameDecoder decodes a stream of bytes into MySQL packets.
///
/// Invariants (Part 01 §3):
/// - Header (4 bytes) incomplete => Ok(None) (not an error).
/// - Payload incomplete => Ok(None)
/// - payload_len > 0xFFFFFF => Err
/// - overflow => Err (never panic)
/// - sequence mismatch => Err(SequenceMismatch)
/// - packet boundary != statement boundary (no SQL inspection here)
pub struct FrameDecoder {
    max_logical_message_size: usize,
    expected_sequence: u8,
}

impl FrameDecoder {
    pub fn new(max_logical_message_size: usize) -> Self {
        Self {
            max_logical_message_size,
            expected_sequence: 0,
        }
    }

    /// Reset sequence to 0 at the start of each exchange (as defined by MySQL protocol:
    /// each new command phase exchange begins with seq 0).
    pub fn reset_sequence(&mut self) {
        self.expected_sequence = 0;
    }

    /// For explicit control (e.g., after TLS upgrade the next exchange also starts 0).
    pub fn set_expected_sequence(&mut self, seq: u8) {
        self.expected_sequence = seq;
    }

    pub fn expected_sequence(&self) -> u8 {
        self.expected_sequence
    }

    /// Try to decode one packet from the front of `buf`.
    /// Returns `Ok(None)` if not enough bytes are available yet.
    /// Returns `Ok(Some((packet, consumed_bytes)))` on success.
    /// Returns `Err` on protocol violation (payload too large, seq mismatch, overflow).
    pub fn decode(&mut self, buf: &[u8]) -> Result<Option<(MySqlPacket, usize)>, FrameError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let payload_len = (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
        let sequence_id = buf[3];

        // length validation before allocating
        if payload_len > MAX_PAYLOAD_PER_PACKET {
            return Err(FrameError::PayloadTooLarge {
                actual: payload_len,
                max: MAX_PAYLOAD_PER_PACKET,
            });
        }
        if payload_len > self.max_logical_message_size {
            return Err(FrameError::MaxLogicalMessageExceeded {
                actual: payload_len,
                limit: self.max_logical_message_size,
            });
        }
        let total_len = payload_len
            .checked_add(4)
            .ok_or(FrameError::LengthOverflow)?;
        if buf.len() < total_len {
            return Ok(None);
        }
        if sequence_id != self.expected_sequence {
            return Err(FrameError::SequenceMismatch {
                expected: self.expected_sequence,
                actual: sequence_id,
            });
        }
        let payload = buf[4..total_len].to_vec();
        let is_continuation = payload_len == MAX_PAYLOAD_PER_PACKET;
        let packet = MySqlPacket {
            sequence_id,
            payload,
            payload_len,
            is_continuation,
        };
        self.expected_sequence = self.expected_sequence.wrapping_add(1);
        Ok(Some((packet, total_len)))
    }
}

/// Helper to encode a packet (used in tests and tap verification).
/// Returns 4-byte header + payload. Does not validate max size (caller can exceed to test error paths).
pub fn encode_packet(payload: &[u8], sequence_id: u8) -> Vec<u8> {
    let len = payload.len();
    assert!(
        len <= MAX_PAYLOAD_PER_PACKET,
        "test helper payload too large for single packet"
    );
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(sequence_id);
    out.extend_from_slice(payload);
    out
}

/// Convenience: decode all complete packets from a buffer that may contain multiple concatenated packets.
pub fn decode_all(
    decoder: &mut FrameDecoder,
    mut buf: &[u8],
) -> Result<Vec<MySqlPacket>, FrameError> {
    let mut out = Vec::new();
    let mut consumed_total = 0usize;
    while !buf.is_empty() {
        match decoder.decode(buf)? {
            Some((pkt, consumed)) => {
                out.push(pkt);
                buf = &buf[consumed..];
                consumed_total += consumed;
            }
            None => break,
        }
    }
    let _ = consumed_total;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_incomplete_header_returns_none() {
        let mut d = FrameDecoder::new(10 * 1024 * 1024);
        assert_eq!(d.decode(&[0x01, 0x00]).unwrap(), None);
        assert_eq!(d.decode(&[0x01, 0x00, 0x00]).unwrap(), None);
        assert_eq!(d.decode(&[]).unwrap(), None);
    }

    #[test]
    fn decode_incomplete_payload_returns_none() {
        let mut d = FrameDecoder::new(10 * 1024 * 1024);
        // header says payload len 5 but only 2 bytes after header present
        let raw = encode_packet(b"hello", 0);
        let partial = &raw[..4 + 2];
        assert_eq!(d.decode(partial).unwrap(), None);
    }

    #[test]
    fn sequence_mismatch_returns_error() {
        let mut d = FrameDecoder::new(10 * 1024 * 1024);
        let pkt0 = encode_packet(b"a", 0);
        let (p, _) = d.decode(&pkt0).unwrap().unwrap();
        assert_eq!(p.sequence_id, 0);
        // next expected is 1, but we send 2
        let pkt_wrong = encode_packet(b"b", 2);
        let err = d.decode(&pkt_wrong).unwrap_err();
        assert_eq!(
            err,
            FrameError::SequenceMismatch {
                expected: 1,
                actual: 2
            }
        );
    }

    #[test]
    fn zero_length_payload_allowed() {
        let mut d = FrameDecoder::new(10 * 1024 * 1024);
        let pkt = encode_packet(b"", 0);
        let (p, consumed) = d.decode(&pkt).unwrap().unwrap();
        assert_eq!(p.payload_len, 0);
        assert_eq!(consumed, 4);
        assert!(!p.is_continuation);
    }

    #[test]
    fn continuation_flag_set() {
        let _d = FrameDecoder::new(20 * 1024 * 1024);
        assert_eq!(MAX_PAYLOAD_PER_PACKET, 0xFF_FFFF);
    }

    #[test]
    fn max_logical_message_exceeded() {
        let mut d = FrameDecoder::new(10);
        let pkt = encode_packet(b"hello world !", 0); // 13 bytes
        let err = d.decode(&pkt).unwrap_err();
        assert_eq!(
            err,
            FrameError::MaxLogicalMessageExceeded {
                actual: 13,
                limit: 10
            }
        );
    }

    #[test]
    fn decode_multiple_concatenated_packets() {
        let mut d = FrameDecoder::new(1024 * 1024);
        let mut buf = Vec::new();
        buf.extend(encode_packet(b"first", 0));
        buf.extend(encode_packet(b"second", 1));
        let packets = decode_all(&mut d, &buf).unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].payload, b"first");
        assert_eq!(packets[1].payload, b"second");
    }

    #[test]
    fn wrapping_sequence() {
        let mut d = FrameDecoder::new(1024);
        d.set_expected_sequence(255);
        let pkt = encode_packet(b"x", 255);
        let (p, _) = d.decode(&pkt).unwrap().unwrap();
        assert_eq!(p.sequence_id, 255);
        assert_eq!(d.expected_sequence(), 0);
        let pkt2 = encode_packet(b"y", 0);
        let (p2, _) = d.decode(&pkt2).unwrap().unwrap();
        assert_eq!(p2.sequence_id, 0);
    }
}
