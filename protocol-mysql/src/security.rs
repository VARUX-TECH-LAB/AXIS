//! FAZ F — Security Hardening helpers (protocol-mysql)
//!
//! Covers three hardening surfaces without touching axis-core / protocol-pg:
//! - F1: `LOAD DATA LOCAL INFILE` — upstream (COM_QUERY / PREPARE) + downstream
//!   (`0xFB` LOCAL INFILE Request) + capability stripping (`CLIENT_LOCAL_FILES`).
//! - F2: `SELECT ... INTO OUTFILE / DUMPFILE` — token-based detection that sees
//!   through subqueries / UNION / CTE / comments / whitespace tricks.
//! - F3: replication commands (`COM_BINLOG_DUMP`, `COM_BINLOG_DUMP_GTID`,
//!   `COM_REGISTER_SLAVE`, `COM_TABLE_DUMP`, `COM_CONNECT_OUT`).
//!
//! All detectors are string/comment aware: `'...'` / `"..."` / backticks /
//! `-- ` / `#` / `/* */` never introduce keywords. This is the same honesty
//! posture as Faz E's `engine_safety` tokenizer.

use crate::command::CommandCode;
use crate::session::CLIENT_LOCAL_FILES;

/// File-writing SELECT target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileIoKind {
    Outfile,
    Dumpfile,
}

impl FileIoKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outfile => "outfile",
            Self::Dumpfile => "dumpfile",
        }
    }
}

/// Strip `CLIENT_LOCAL_FILES` (0x80) from a capability set.
/// Used on both handshake legs (F1 upstream MUST + downstream SHOULD).
pub fn strip_local_files_cap(caps: u32) -> u32 {
    caps & !CLIENT_LOCAL_FILES
}

/// `CLIENT_SSL` (0x0800) capability bit.
///
/// FAZ H (O-G1-TLS): the bit is no longer stripped unconditionally. When
/// real TLS termination is configured (`TapConfig.tls = Some`), the bit is
/// HONEST and must stay advertised in the downstream greeting (the tap can
/// actually terminate TLS). When TLS is NOT configured (default profile),
/// the bit keeps being stripped - a plaintext relay must not advertise TLS
/// or a client's SSLRequest TLS ClientHello would be eaten as MySQL framing
/// (G.1 root cause, raw evidence 2026-09-04). See
/// `rewrite_server_handshake_downstream_strip(payload, keep_client_ssl)`.
pub const CLIENT_SSL: u32 = 0x0000_0800;

/// Rewrite a client HandshakeResponse / SSL-request payload with the
/// `CLIENT_LOCAL_FILES` bit cleared. Returns `Some(new_payload)` when the bit
/// was present and cleared, `None` when untouched (bit absent or too short).
pub fn rewrite_client_handshake_payload_strip_local(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 4 {
        return None;
    }
    let caps = (payload[0] as u32)
        | ((payload[1] as u32) << 8)
        | ((payload[2] as u32) << 16)
        | ((payload[3] as u32) << 24);
    if (caps & CLIENT_LOCAL_FILES) == 0 {
        return None;
    }
    let stripped = strip_local_files_cap(caps);
    let mut out = payload.to_vec();
    out[0..4].copy_from_slice(&stripped.to_le_bytes());
    Some(out)
}

/// Downstream greeting rewrite (server -> client leg ONLY; the upstream leg
/// is never touched): clear the capability bits the tap cannot honestly
/// advertise to a client:
/// - `CLIENT_LOCAL_FILES` (F1 downstream SHOULD, always), and
/// - `CLIENT_SSL` — ONLY when `keep_client_ssl == false` (default plaintext
///   profile). When the tap is configured with real TLS termination
///   (`TapConfig.tls = Some`), the caller passes `true`: the tap CAN
///   terminate TLS, so the bit stays advertised and a client's SSLRequest
///   triggers the Faz H TLS upgrade instead of the G.1 deny.
///
/// Returns `Some((new_payload, cleared_flag_names))` when at least one bit was
/// cleared, `None` when the payload is unparseable or nothing was cleared.
pub fn rewrite_server_handshake_downstream_strip(
    payload: &[u8],
    keep_client_ssl: bool,
) -> Option<(Vec<u8>, Vec<&'static str>)> {
    if payload.first() != Some(&0x0A) {
        return None;
    }
    // protocol_version(1) + server_version(NUL) + conn_id(4) + auth-part-1(8)
    // + filler(1) + caps_lower(2) + charset(1) + status(2) + caps_upper(2)
    let mut pos = 1usize;
    let nul = payload.get(pos..)?.iter().position(|&b| b == 0)?;
    pos += nul + 1;
    // need conn_id(4) + auth1(8) + filler(1) + caps_lower(2)
    if payload.len() < pos + 4 + 8 + 1 + 2 + 1 + 2 + 2 {
        return None;
    }
    let lower_off = pos + 4 + 8 + 1;
    let upper_off = lower_off + 2 + 1 + 2;
    let lower = (payload[lower_off] as u32) | ((payload[lower_off + 1] as u32) << 8);
    let upper = (payload[upper_off] as u32) | ((payload[upper_off + 1] as u32) << 8);
    let caps = lower | (upper << 16);
    let mut cleared: Vec<&'static str> = Vec::new();
    let mut stripped = caps;
    if (stripped & CLIENT_LOCAL_FILES) != 0 {
        stripped = strip_local_files_cap(stripped);
        cleared.push("CLIENT_LOCAL_FILES");
    }
    if !keep_client_ssl && (stripped & CLIENT_SSL) != 0 {
        stripped &= !CLIENT_SSL;
        cleared.push("CLIENT_SSL");
    }
    if cleared.is_empty() {
        return None;
    }
    let lower_new = (stripped & 0xFFFF) as u16;
    let upper_new = ((stripped >> 16) & 0xFFFF) as u16;
    let mut out = payload.to_vec();
    out[lower_off..lower_off + 2].copy_from_slice(&lower_new.to_le_bytes());
    out[upper_off..upper_off + 2].copy_from_slice(&upper_new.to_le_bytes());
    Some((out, cleared))
}

/// Server -> client `LOCAL INFILE Request` marker: first payload byte `0xFB`.
/// In the command phase this byte is unambiguous (auth uses `0xFE`/`0x01`,
/// OK is `0x00`, ERR is `0xFF`, EOF is `0xFE` with length < 9 but never `0xFB`).
pub fn is_local_infile_request(payload: &[u8]) -> bool {
    payload.first() == Some(&0xFB)
}

/// True when the command is a replication data-plane command (F3).
/// `COM_TABLE_DUMP` (0x13) / `COM_CONNECT_OUT` (0x14) are included under
/// "vb." (historical replication family); they are denied with the same
/// reject-path semantics.
pub fn is_replication_command(code: CommandCode) -> bool {
    matches!(
        code,
        CommandCode::BinlogDump
            | CommandCode::BinlogDumpGtid
            | CommandCode::RegisterSlave
            | CommandCode::TableDump
            | CommandCode::ConnectOut
    )
}

/// Lowercase word stream of SQL with strings / quoted identifiers / comments
/// removed. Backtick identifiers are skipped entirely so `` `into` `` can
/// never be mistaken for the `INTO` keyword.
fn sql_words(sql: &str) -> Vec<String> {
    #[derive(PartialEq)]
    enum St {
        Normal,
        Single,
        Double,
        Backtick,
        LineDash,
        LineHash,
        Block,
    }
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut st = St::Normal;
    let bytes = sql.as_bytes();
    let mut i = 0;
    macro_rules! flush {
        () => {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
        };
    }
    while i < bytes.len() {
        let c = bytes[i] as char;
        match st {
            St::Normal => match c {
                '\'' => {
                    flush!();
                    st = St::Single;
                    i += 1;
                }
                '"' => {
                    flush!();
                    st = St::Double;
                    i += 1;
                }
                '`' => {
                    flush!();
                    st = St::Backtick;
                    i += 1;
                }
                '-' if i + 1 < bytes.len()
                    && bytes[i + 1] == b'-'
                    && (i + 2 >= bytes.len() || (bytes[i + 2] as char).is_whitespace()) =>
                {
                    flush!();
                    st = St::LineDash;
                    i += 2;
                }
                '#' => {
                    flush!();
                    st = St::LineHash;
                    i += 1;
                }
                '/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                    flush!();
                    st = St::Block;
                    i += 2;
                }
                c if c.is_ascii_alphanumeric() || c == '_' || c == '$' => {
                    cur.push(c.to_ascii_lowercase());
                    i += 1;
                }
                _ => {
                    flush!();
                    i += 1;
                }
            },
            St::Single => {
                if c == '\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if c == '\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::Double => {
                if c == '\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if c == '"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                    } else {
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::Backtick => {
                if c == '`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        i += 2;
                    } else {
                        st = St::Normal;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::LineDash | St::LineHash => {
                if c == '\n' || c == '\r' {
                    st = St::Normal;
                }
                i += 1;
            }
            St::Block => {
                if c == '*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    st = St::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    flush!();
    words
}

fn is_load_modifier(w: &str) -> bool {
    matches!(w, "low_priority" | "concurrent")
}

/// Token-based `LOAD DATA [LOW_PRIORITY|CONCURRENT] [LOCAL] INFILE` detector.
/// Scans the whole statement word stream, so leading comments / extra
/// whitespace / newlines can never hide the shape. String literals and
/// comments are already removed by [`sql_words`].
fn load_data_at(words: &[String], start: usize) -> Option<bool> {
    // words[start] == "load", words[start+1] == "data"
    let mut j = start + 2;
    while j < words.len() && is_load_modifier(&words[j]) {
        j += 1;
    }
    let mut is_local = false;
    if j < words.len() && words[j] == "local" {
        is_local = true;
        j += 1;
        while j < words.len() && is_load_modifier(&words[j]) {
            j += 1;
        }
    }
    if j < words.len() && words[j] == "infile" {
        Some(is_local)
    } else {
        None
    }
}

/// True when the SQL contains a `LOAD DATA ... INFILE` shape anywhere outside
/// strings/comments (conservative: any position, not just statement start).
pub fn is_load_data_any(sql: &str) -> bool {
    let words = sql_words(sql);
    for i in 0..words.len() {
        if words[i] == "load"
            && i + 1 < words.len()
            && words[i + 1] == "data"
            && load_data_at(&words, i).is_some()
        {
            return true;
        }
    }
    false
}

/// True only for the `LOCAL` variant: `LOAD DATA [..] LOCAL INFILE`.
pub fn is_load_data_local(sql: &str) -> bool {
    let words = sql_words(sql);
    for i in 0..words.len() {
        if words[i] == "load"
            && i + 1 < words.len()
            && words[i + 1] == "data"
            && load_data_at(&words, i) == Some(true)
        {
            return true;
        }
    }
    false
}

/// Token-based `INTO OUTFILE / DUMPFILE` detector. Scans the whole statement,
/// so subquery / UNION / CTE / derived-table positions are all covered (F2
/// explicitly requires more than top-level keyword matching). Returns the
/// kind of the first hit outside strings/comments.
pub fn detect_file_io(sql: &str) -> Option<FileIoKind> {
    let words = sql_words(sql);
    for i in 0..words.len() {
        if words[i] == "into" && i + 1 < words.len() {
            match words[i + 1].as_str() {
                "outfile" => return Some(FileIoKind::Outfile),
                "dumpfile" => return Some(FileIoKind::Dumpfile),
                _ => {}
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_data_local_forms() {
        assert!(is_load_data_local(
            "LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "load data local infile '/tmp/x' into table t"
        ));
        assert!(is_load_data_local(
            "LOAD DATA CONCURRENT LOCAL INFILE '/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "LOAD DATA LOW_PRIORITY LOCAL INFILE '/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "LOAD /*c*/ DATA LOCAL INFILE '/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "LOAD DATA /*c*/ LOCAL /*c*/ INFILE '/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "LOAD DATA\nLOCAL\nINFILE '/x' INTO TABLE t"
        ));
        assert!(is_load_data_local(
            "/* lead */ LOAD DATA LOCAL INFILE '/x' INTO TABLE t"
        ));
        assert!(!is_load_data_local("LOAD DATA INFILE '/x' INTO TABLE t"));
        assert!(!is_load_data_local(
            "SELECT 'LOAD DATA LOCAL INFILE' FROM t"
        ));
        assert!(!is_load_data_local("SELECT * FROM t"));
        // modifiers without LOCAL are not local
        assert!(!is_load_data_local(
            "LOAD DATA CONCURRENT INFILE '/x' INTO TABLE t"
        ));
    }

    #[test]
    fn load_data_any_covers_both() {
        assert!(is_load_data_any("LOAD DATA LOCAL INFILE '/x' INTO TABLE t"));
        assert!(is_load_data_any("LOAD DATA INFILE '/x' INTO TABLE t"));
        assert!(!is_load_data_any("SELECT * FROM t"));
        assert!(!is_load_data_any("SELECT 'LOAD DATA INFILE' FROM t"));
    }

    #[test]
    fn file_io_hidden_positions() {
        // top-level
        assert_eq!(
            detect_file_io("SELECT * FROM t INTO OUTFILE '/tmp/x'"),
            Some(FileIoKind::Outfile)
        );
        assert_eq!(
            detect_file_io("SELECT * FROM t INTO DUMPFILE '/tmp/x'"),
            Some(FileIoKind::Dumpfile)
        );
        // subquery
        assert_eq!(
            detect_file_io("SELECT * FROM (SELECT * FROM t INTO OUTFILE '/tmp/x') a"),
            Some(FileIoKind::Outfile)
        );
        // UNION
        assert_eq!(
            detect_file_io("SELECT * FROM a UNION SELECT * FROM t INTO DUMPFILE '/tmp/x'"),
            Some(FileIoKind::Dumpfile)
        );
        // CTE body
        assert_eq!(
            detect_file_io("WITH x AS (SELECT * FROM t INTO OUTFILE '/tmp/x') SELECT * FROM x"),
            Some(FileIoKind::Outfile)
        );
        // comment / whitespace obfuscation still detected (fail-closed)
        assert_eq!(
            detect_file_io("SELECT * FROM t INTO /*c*/ OUTFILE '/tmp/x'"),
            Some(FileIoKind::Outfile)
        );
        assert_eq!(
            detect_file_io("SELECT * FROM t INTO\n\tOUTFILE '/tmp/x'"),
            Some(FileIoKind::Outfile)
        );
        // string literal must NOT trigger
        assert_eq!(detect_file_io("SELECT 'INTO OUTFILE' FROM t"), None);
        assert_eq!(detect_file_io("SELECT \"INTO DUMPFILE\" FROM t"), None);
        // comment content must NOT trigger
        assert_eq!(detect_file_io("SELECT 1 /* INTO OUTFILE */"), None);
        // INTO @var is not file IO
        assert_eq!(detect_file_io("SELECT * FROM t INTO @var"), None);
        // backtick identifier must NOT trigger
        assert_eq!(detect_file_io("SELECT `into` FROM t"), None);
    }

    #[test]
    fn local_infile_request_marker() {
        assert!(is_local_infile_request(&[0xFB]));
        assert!(is_local_infile_request(&[0xFB, b'/', b't', b'm', b'p']));
        assert!(!is_local_infile_request(&[0x00]));
        assert!(!is_local_infile_request(&[0xFF]));
        assert!(!is_local_infile_request(&[]));
    }

    #[test]
    fn strip_caps_helpers() {
        assert_eq!(strip_local_files_cap(0xFFFF_FFFF) & CLIENT_LOCAL_FILES, 0);
        assert_eq!(strip_local_files_cap(0), 0);
        // client handshake rewrite
        let mut payload = vec![0u8; 32];
        payload[0..4].copy_from_slice(&(CLIENT_LOCAL_FILES | 0x0200).to_le_bytes());
        let rewritten = rewrite_client_handshake_payload_strip_local(&payload).unwrap();
        let caps = u32::from_le_bytes([rewritten[0], rewritten[1], rewritten[2], rewritten[3]]);
        assert_eq!(caps & CLIENT_LOCAL_FILES, 0);
        assert_ne!(rewritten, payload);
        // already stripped -> None
        let mut payload2 = vec![0u8; 32];
        payload2[0..4].copy_from_slice(&0x0200u32.to_le_bytes());
        assert!(rewrite_client_handshake_payload_strip_local(&payload2).is_none());
        assert!(rewrite_client_handshake_payload_strip_local(&[]).is_none());
    }

    #[test]
    fn server_handshake_strip() {
        // Build minimal HandshakeV10: 0x0A + "8.4.11\0" + conn_id(4) + auth1(8)
        // + filler(1) + caps_lower(2, with LOCAL + SSL) + charset(1) + status(2)
        // + caps_upper(2) + rest
        let mut payload = vec![0x0A];
        payload.extend_from_slice(b"8.4.11\x00");
        payload.extend_from_slice(&[1, 2, 3, 4]); // conn id
        payload.extend_from_slice(&[9u8; 8]); // auth part1
        payload.push(0x00); // filler
        let caps: u32 = CLIENT_LOCAL_FILES | CLIENT_SSL | 0x0000_FFFF;
        let lower = (caps & 0xFFFF) as u16;
        let upper = ((caps >> 16) & 0xFFFF) as u16;
        payload.extend_from_slice(&lower.to_le_bytes());
        payload.push(45); // charset
        payload.extend_from_slice(&[0x02, 0x00]); // status
        payload.extend_from_slice(&upper.to_le_bytes());
        payload.push(21); // auth len
        payload.extend_from_slice(&[0u8; 10]); // reserved
        let (rewritten, cleared) =
            rewrite_server_handshake_downstream_strip(&payload, false).unwrap();
        assert_eq!(
            cleared,
            vec!["CLIENT_LOCAL_FILES", "CLIENT_SSL"],
            "both advertised bits must be cleared downstream"
        );
        // re-parse caps
        let mut pos = 1usize;
        let nul = payload[pos..].iter().position(|&b| b == 0).unwrap();
        pos += nul + 1;
        let lower_off = pos + 4 + 8 + 1;
        let upper_off = lower_off + 2 + 1 + 2;
        let lower2 = (rewritten[lower_off] as u32) | ((rewritten[lower_off + 1] as u32) << 8);
        let upper2 = (rewritten[upper_off] as u32) | ((rewritten[upper_off + 1] as u32) << 8);
        let caps2 = lower2 | (upper2 << 16);
        assert_eq!(caps2 & CLIENT_LOCAL_FILES, 0);
        assert_eq!(
            caps2 & CLIENT_SSL,
            0,
            "CLIENT_SSL must be stripped downstream (TODO FAZ H)"
        );
        // SSL-only greeting (LOCAL bit clear): only the SSL bit is reported
        let caps_ssl_only: u32 = CLIENT_SSL | 0x0000_F77F;
        let mut payload3 = vec![0x0A];
        payload3.extend_from_slice(b"8.4.11\x00");
        payload3.extend_from_slice(&[1, 2, 3, 4]);
        payload3.extend_from_slice(&[9u8; 8]);
        payload3.push(0x00);
        payload3.extend_from_slice(&((caps_ssl_only & 0xFFFF) as u16).to_le_bytes());
        payload3.push(45);
        payload3.extend_from_slice(&[0x02, 0x00]);
        payload3.extend_from_slice(&((caps_ssl_only >> 16) as u16).to_le_bytes());
        payload3.push(21);
        payload3.extend_from_slice(&[0u8; 10]);
        let (rewritten3, cleared3) =
            rewrite_server_handshake_downstream_strip(&payload3, false).unwrap();
        assert_eq!(cleared3, vec!["CLIENT_SSL"]);
        let lower3 = (rewritten3[lower_off] as u32) | ((rewritten3[lower_off + 1] as u32) << 8);
        let upper3 = (rewritten3[upper_off] as u32) | ((rewritten3[upper_off + 1] as u32) << 8);
        assert_eq!((lower3 | (upper3 << 16)) & CLIENT_SSL, 0);
        // FAZ H: with keep_client_ssl=true (TLS termination configured) the
        // CLIENT_SSL bit STAYS advertised - only CLIENT_LOCAL_FILES clears.
        // Both bits present so something IS cleared (Some return).
        let caps_both: u32 = CLIENT_LOCAL_FILES | CLIENT_SSL | 0x0000_F77F;
        let mut payload4 = vec![0x0A];
        payload4.extend_from_slice(b"8.4.11\x00");
        payload4.extend_from_slice(&[1, 2, 3, 4]);
        payload4.extend_from_slice(&[9u8; 8]);
        payload4.push(0x00);
        payload4.extend_from_slice(&((caps_both & 0xFFFF) as u16).to_le_bytes());
        payload4.push(45);
        payload4.extend_from_slice(&[0x02, 0x00]);
        payload4.extend_from_slice(&((caps_both >> 16) as u16).to_le_bytes());
        payload4.push(21);
        payload4.extend_from_slice(&[0u8; 10]);
        let (rewritten4, cleared4) =
            rewrite_server_handshake_downstream_strip(&payload4, true).unwrap();
        assert_eq!(
            cleared4,
            vec!["CLIENT_LOCAL_FILES"],
            "with TLS termination configured, CLIENT_SSL must NOT be stripped"
        );
        // re-parse caps on the keep_client_ssl=true rewrite
        let mut pos4 = 1usize;
        let nul4 = payload4[pos4..].iter().position(|&b| b == 0).unwrap();
        pos4 += nul4 + 1;
        let lower_off4 = pos4 + 4 + 8 + 1;
        let upper_off4 = lower_off4 + 2 + 1 + 2;
        let lower4 = (rewritten4[lower_off4] as u32) | ((rewritten4[lower_off4 + 1] as u32) << 8);
        let upper4 = (rewritten4[upper_off4] as u32) | ((rewritten4[upper_off4 + 1] as u32) << 8);
        let caps4 = lower4 | (upper4 << 16);
        assert_eq!(caps4 & CLIENT_LOCAL_FILES, 0);
        assert_ne!(
            caps4 & CLIENT_SSL,
            0,
            "CLIENT_SSL must remain advertised when TLS termination is configured"
        );
        // already-stripped greeting -> None
        assert!(rewrite_server_handshake_downstream_strip(&rewritten, false).is_none());
        // non-handshake -> None
        assert!(rewrite_server_handshake_downstream_strip(&[0x00, 0x01], false).is_none());
    }

    #[test]
    fn replication_commands_covered() {
        assert!(is_replication_command(CommandCode::BinlogDump));
        assert!(is_replication_command(CommandCode::BinlogDumpGtid));
        assert!(is_replication_command(CommandCode::RegisterSlave));
        assert!(is_replication_command(CommandCode::TableDump));
        assert!(is_replication_command(CommandCode::ConnectOut));
        assert!(!is_replication_command(CommandCode::Query));
        assert!(!is_replication_command(CommandCode::Ping));
    }
}
