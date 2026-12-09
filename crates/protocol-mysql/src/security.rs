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

// ---------------------------------------------------------------------------
// Parse-affecting session state (VLS gate)
//
// The statement splitter (tokenizer.rs) and the effect extractor always treat a
// backslash as an escape and a double quote as a string delimiter. That model is
// only correct while the session runs without the sql_mode flags below. AXIS
// cannot re-derive the meaning of subsequent statements once the server parses
// them differently, so enabling such a flag is denied at hard-deny level, where
// no policy ALLOW can reach it, instead of being modelled.
// ---------------------------------------------------------------------------

/// sql_mode flags that change how the server tokenizes or parses SQL text.
///
/// ANSI is listed explicitly: the server expands it to
/// REAL_AS_FLOAT,PIPES_AS_CONCAT,ANSI_QUOTES,IGNORE_SPACE,ONLY_FULL_GROUP_BY
/// (verified against MySQL 8.4.11), so it implies three parse-affecting flags.
pub const PARSE_AFFECTING_SQL_MODE_FLAGS: &[&str] = &[
    "ANSI",
    "ANSI_QUOTES",
    "HIGH_NOT_PRECEDENCE",
    "IGNORE_SPACE",
    "NO_BACKSLASH_ESCAPES",
    "PIPES_AS_CONCAT",
];

/// Mode names the server accepts that do not change tokenization or grammar.
///
/// Enumerated against MySQL 8.4.11 by assigning each candidate name. Anything
/// outside this list and PARSE_AFFECTING_SQL_MODE_FLAGS is unresolvable and
/// denied: an unknown mode name cannot be proven parse-neutral.
pub const PROVEN_PARSE_NEUTRAL_SQL_MODE_FLAGS: &[&str] = &[
    "ALLOW_INVALID_DATES",
    "ERROR_FOR_DIVISION_BY_ZERO",
    "NO_AUTO_VALUE_ON_ZERO",
    "NO_ENGINE_SUBSTITUTION",
    "NO_ZERO_DATE",
    "NO_ZERO_IN_DATE",
    "ONLY_FULL_GROUP_BY",
    "PAD_CHAR_TO_FULL_LENGTH",
    "REAL_AS_FLOAT",
    "STRICT_ALL_TABLES",
    "STRICT_TRANS_TABLES",
    "TIME_TRUNCATE_FRACTIONAL",
    "TRADITIONAL",
];

/// Deny reason codes for the parse-state gate (audit visible).
pub const DENY_PARSE_AFFECTING_SQL_MODE: &str = "parse_affecting_sql_mode";
pub const DENY_SQL_MODE_UNRESOLVED: &str = "sql_mode_value_unresolved";
pub const DENY_GLOBAL_SQL_MODE_WRITE: &str = "global_sql_mode_write";

/// Hard-deny rule id for the parse-state gate.
pub const PARSE_STATE_HARD_DENY_RULE: &str = "mysql.invariant.parse_state_hard_deny";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlModeWrite {
    /// Statement does not assign the sql_mode system variable.
    NotSqlModeWrite,
    /// Assigns sql_mode to a value proven free of parse-affecting flags.
    ParseNeutral,
    /// Must not reach the server. flags is non-empty only for
    /// DENY_PARSE_AFFECTING_SQL_MODE.
    Denied {
        reason: &'static str,
        flags: Vec<&'static str>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    /// Identifier, keyword or scoped variable suffix.
    Word(String),
    /// Single quoted string literal, quotes and escapes removed.
    Literal(String),
    /// One at-sign; a run of two addresses a system variable, one a user
    /// variable, which must not be confused with the system one.
    At,
    Eq,
    Comma,
    Semi,
    /// Anything else: parentheses, operators, double quoted and backtick
    /// spans, which carry no comparable value.
    Odd,
}

const QUOTE_SINGLE: u8 = 0x27;
const QUOTE_DOUBLE: u8 = 0x22;
const QUOTE_BACKTICK: u8 = 0x60;
const BYTE_BACKSLASH: u8 = 0x5C;
const BYTE_NEWLINE: u8 = 0x0A;
const BYTE_CR: u8 = 0x0D;
const BYTE_DASH: u8 = 0x2D;
const BYTE_HASH: u8 = 0x23;
const BYTE_SLASH: u8 = 0x2F;
const BYTE_STAR: u8 = 0x2A;
const BYTE_EQ: u8 = 0x3D;
const BYTE_COLON: u8 = 0x3A;
const BYTE_COMMA: u8 = 0x2C;
const BYTE_SEMI: u8 = 0x3B;
const BYTE_BANG: u8 = 0x21;
const BYTE_PLUS: u8 = 0x2B;

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.')
}

fn is_line_break(c: u8) -> bool {
    c == BYTE_NEWLINE || c == BYTE_CR
}

/// Split a statement into comparison pieces. Err on an unterminated string,
/// backtick identifier or block comment: nothing about such a value can be
/// proven, so the caller denies. Executable comment markers /*! and /*+ are
/// skipped as markers only: their content is scanned like any other text.
fn scan_pieces(sql: &str) -> Result<Vec<Piece>, ()> {
    let bytes = sql.as_bytes();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == QUOTE_SINGLE || c == QUOTE_DOUBLE {
            let mut value = String::new();
            let mut j = i + 1;
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == BYTE_BACKSLASH && j + 1 < bytes.len() {
                    value.push(bytes[j + 1] as char);
                    j += 2;
                    continue;
                }
                if bytes[j] == c {
                    if j + 1 < bytes.len() && bytes[j + 1] == c {
                        value.push(c as char);
                        j += 2;
                        continue;
                    }
                    closed = true;
                    j += 1;
                    break;
                }
                value.push(bytes[j] as char);
                j += 1;
            }
            if !closed {
                return Err(());
            }
            // A double quoted span is a string only while ANSI_QUOTES is off,
            // so it is never comparable here: keep it opaque.
            pieces.push(if c == QUOTE_SINGLE {
                Piece::Literal(value)
            } else {
                Piece::Odd
            });
            i = j;
            continue;
        }
        if c == QUOTE_BACKTICK {
            let mut j = i + 1;
            loop {
                if j >= bytes.len() {
                    return Err(());
                }
                if bytes[j] == QUOTE_BACKTICK {
                    if j + 1 < bytes.len() && bytes[j + 1] == QUOTE_BACKTICK {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j += 1;
            }
            pieces.push(Piece::Odd);
            i = j + 1;
            continue;
        }
        if c == BYTE_DASH
            && i + 1 < bytes.len()
            && bytes[i + 1] == BYTE_DASH
            && (i + 2 >= bytes.len() || (bytes[i + 2] as char).is_whitespace())
        {
            i += 2;
            while i < bytes.len() && !is_line_break(bytes[i]) {
                i += 1;
            }
            continue;
        }
        if c == BYTE_HASH {
            i += 1;
            while i < bytes.len() && !is_line_break(bytes[i]) {
                i += 1;
            }
            continue;
        }
        if c == BYTE_SLASH && i + 1 < bytes.len() && bytes[i + 1] == BYTE_STAR {
            if i + 2 < bytes.len() && (bytes[i + 2] == BYTE_BANG || bytes[i + 2] == BYTE_PLUS) {
                // The server EXECUTES this text, so it is scanned instead of
                // skipped: the version-comment form is a real sql_mode write.
                i += 3;
                continue;
            }
            match find_block_comment_end(bytes, i + 2) {
                Some(end) => {
                    i = end + 2;
                    continue;
                }
                None => return Err(()),
            }
        }
        if c == BYTE_EQ {
            pieces.push(Piece::Eq);
            i += 1;
            continue;
        }
        if c == BYTE_COLON && i + 1 < bytes.len() && bytes[i + 1] == BYTE_EQ {
            pieces.push(Piece::Eq);
            i += 2;
            continue;
        }
        if c == BYTE_COMMA {
            pieces.push(Piece::Comma);
            i += 1;
            continue;
        }
        if c == BYTE_SEMI {
            pieces.push(Piece::Semi);
            i += 1;
            continue;
        }
        if c == b'@' {
            pieces.push(Piece::At);
            i += 1;
            continue;
        }
        if (c as char).is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if is_word_byte(c) {
            let start = i;
            while i < bytes.len() && is_word_byte(bytes[i]) {
                i += 1;
            }
            pieces.push(Piece::Word(sql[start..i].to_ascii_uppercase()));
            continue;
        }
        pieces.push(Piece::Odd);
        i += 1;
    }
    Ok(pieces)
}

fn find_block_comment_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i + 1 < bytes.len() {
        if bytes[i] == BYTE_STAR && bytes[i + 1] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn contains_needle_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
}

/// Resolve one left hand side into (variable name, is global scope).
///
/// at_count 0 means a bare system variable (sql_mode), 1 a user variable
/// (@sql_mode) which is never the session sql_mode, 2 or more a system
/// variable that may carry a SESSION/LOCAL/GLOBAL prefix.
fn resolve_lhs(pieces: &[Piece]) -> Option<(&str, bool)> {
    let mut at_count = 0usize;
    let mut scope_word: Option<&str> = None;
    let mut last_word: Option<&str> = None;
    for piece in pieces {
        match piece {
            Piece::At => at_count += 1,
            Piece::Word(word) => {
                // SET GLOBAL sql_mode=... spells the scope as its own word.
                if last_word.is_none() && matches!(word.as_str(), "SESSION" | "LOCAL" | "GLOBAL") {
                    scope_word = Some(word.as_str());
                }
                last_word = Some(word.as_str());
            }
            _ => return None,
        }
    }
    let word = last_word?;
    if at_count == 1 {
        // A user variable is never the session sql_mode.
        return Some(("USER_VARIABLE", false));
    }
    let mut global = scope_word == Some("GLOBAL");
    let mut name = word;
    if let Some(dot) = word.find('.') {
        // SET @@global.sql_mode=... spells it as GLOBAL.SQL_MODE.
        let prefix = &word[..dot];
        if matches!(prefix, "SESSION" | "LOCAL" | "GLOBAL") {
            global = global || prefix == "GLOBAL";
            name = &word[dot + 1..];
        }
    }
    Some((name, global))
}

/// Classification of one quoted mode list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeList {
    Neutral,
    Affecting(Vec<&'static str>),
    /// Carries a mode name AXIS cannot prove parse-neutral.
    Unprovable,
}

/// Classify a comma separated sql_mode list. Also used by the startup gate to
/// judge the server default a new session inherits.
///
/// A parse-affecting name wins over an unprovable one: both deny, but the
/// concrete flag is the accurate reason and is reported to the audit.
pub fn classify_mode_list(value: &str) -> ModeList {
    let mut affecting: Vec<&'static str> = Vec::new();
    let mut unprovable = false;
    for item in value.split(',') {
        let flag = item.trim().to_ascii_uppercase();
        if flag.is_empty() {
            continue;
        }
        if PROVEN_PARSE_NEUTRAL_SQL_MODE_FLAGS
            .iter()
            .any(|known| *known == flag)
        {
            continue;
        }
        match PARSE_AFFECTING_SQL_MODE_FLAGS
            .iter()
            .find(|known| **known == flag)
        {
            Some(known) => affecting.push(*known),
            None => unprovable = true,
        }
    }
    if !affecting.is_empty() {
        ModeList::Affecting(affecting)
    } else if unprovable {
        ModeList::Unprovable
    } else {
        ModeList::Neutral
    }
}

fn literal_value(piece: &Piece) -> &str {
    match piece {
        Piece::Literal(value) => value,
        _ => "",
    }
}

fn deny(reason: &'static str) -> SqlModeWrite {
    SqlModeWrite::Denied {
        reason,
        flags: Vec::new(),
    }
}

/// Walk every SET assignment list in the piece stream and classify sql_mode.
///
/// Deny precedence: a global-scope write, then a parse-affecting flag (the
/// accurate reason), then any shape that cannot be proven.
fn scan_assignments(pieces: &[Piece]) -> SqlModeWrite {
    let mut affecting: Vec<&'static str> = Vec::new();
    let mut unprovable = false;
    let mut global_write = false;
    let mut saw_sql_mode = false;
    let mut index = 0usize;
    while index < pieces.len() {
        if !matches!(&pieces[index], Piece::Word(word) if word == "SET") {
            index += 1;
            continue;
        }
        let list_end = pieces[index + 1..]
            .iter()
            .position(|piece| matches!(piece, Piece::Semi))
            .map(|offset| index + 1 + offset)
            .unwrap_or(pieces.len());
        let mut cursor = index + 1;
        while cursor < list_end {
            let Some(offset) = pieces[cursor..list_end]
                .iter()
                .position(|piece| matches!(piece, Piece::Eq))
            else {
                break;
            };
            let eq_at = cursor + offset;
            // A variable name starts after the previous item separator.
            let lhs_start = (cursor..eq_at)
                .rev()
                .find(|at| matches!(&pieces[*at], Piece::Comma))
                .map(|at| at + 1)
                .unwrap_or(cursor);
            let rhs_end = pieces[eq_at + 1..list_end]
                .iter()
                .position(|piece| matches!(piece, Piece::Comma))
                .map(|offset| eq_at + 1 + offset)
                .unwrap_or(list_end);
            match resolve_lhs(&pieces[lhs_start..eq_at]) {
                Some(("SQL_MODE", is_global)) => {
                    saw_sql_mode = true;
                    if is_global {
                        global_write = true;
                    } else if rhs_end != eq_at + 2
                        || !matches!(&pieces[eq_at + 1], Piece::Literal(_))
                    {
                        // Anything but exactly one quoted literal: DEFAULT, a
                        // function call, a variable, a double quoted span.
                        unprovable = true;
                    } else {
                        match classify_mode_list(literal_value(&pieces[eq_at + 1])) {
                            ModeList::Neutral => {}
                            ModeList::Affecting(flags) => affecting.extend(flags),
                            ModeList::Unprovable => unprovable = true,
                        }
                    }
                }
                Some(_) => {}
                None => {
                    if pieces[lhs_start..eq_at]
                        .iter()
                        .any(|piece| matches!(piece, Piece::Word(word) if word == "SQL_MODE"))
                    {
                        saw_sql_mode = true;
                        unprovable = true;
                    }
                }
            }
            cursor = rhs_end;
        }
        index = cursor.max(index + 1);
    }
    if !saw_sql_mode {
        return SqlModeWrite::NotSqlModeWrite;
    }
    if global_write {
        return deny(DENY_GLOBAL_SQL_MODE_WRITE);
    }
    if !affecting.is_empty() {
        return SqlModeWrite::Denied {
            reason: DENY_PARSE_AFFECTING_SQL_MODE,
            flags: affecting,
        };
    }
    if unprovable {
        return deny(DENY_SQL_MODE_UNRESOLVED);
    }
    SqlModeWrite::ParseNeutral
}

/// Detect an assignment of the sql_mode system variable and classify its value.
///
/// Deliberately narrow on the allow side: only a single-quoted literal whose
/// every flag is proven parse-neutral yields ParseNeutral. Function calls,
/// variables, DEFAULT, double quoted values, @@global writes, executable
/// comments, unparseable text and unknown mode names all deny, so no spelling
/// AXIS does not model can widen the gate.
pub fn sql_mode_write(sql: &str) -> SqlModeWrite {
    if !contains_needle_ignore_case(sql.as_bytes(), b"SQL_MODE") {
        return SqlModeWrite::NotSqlModeWrite;
    }
    let pieces = match scan_pieces(sql) {
        Ok(parts) => parts,
        Err(()) => return deny(DENY_SQL_MODE_UNRESOLVED),
    };
    let direct = scan_assignments(&pieces);
    if direct != SqlModeWrite::NotSqlModeWrite {
        return direct;
    }
    // PREPARE stmt FROM 'SET sql_mode=...' stores the text for later execution.
    // The payload of the assignment is a literal, so it is scanned one level
    // deeper. Single level only: nesting is already denied as unresolvable.
    if matches!(pieces.first(), Some(Piece::Word(word)) if word == "PREPARE" || word == "EXECUTE") {
        for piece in &pieces {
            if let Piece::Literal(inner) = piece {
                if contains_needle_ignore_case(inner.as_bytes(), b"SQL_MODE") {
                    if let Ok(inner_pieces) = scan_pieces(inner) {
                        let nested = scan_assignments(&inner_pieces);
                        if nested != SqlModeWrite::NotSqlModeWrite {
                            return nested;
                        }
                    }
                }
            }
        }
    }
    SqlModeWrite::NotSqlModeWrite
}

/// Handshake collation id to a character set family AXIS decodes correctly.
///
/// Derived from MySQL 8.4.11 with
/// SELECT CHARACTER_SET_NAME, GROUP_CONCAT(ID ORDER BY ID)
///   FROM information_schema.COLLATIONS GROUP BY CHARACTER_SET_NAME
/// restricted to the families whose bytes the relay decodes as that family and
/// to the ids addressable by the one byte handshake charset field. ascii is
/// deliberately absent: the relay does not decode it as ASCII, and this gate
/// only tightens behaviour, it never widens it.
pub fn charset_family(id: u8) -> Option<&'static str> {
    match id {
        5 | 8 | 15 | 31 | 47 | 48 | 49 | 94 => Some("latin1"),
        33 | 76 | 83 | 192..=215 | 223 => Some("utf8mb3"),
        45 | 46 | 224..=247 | 255 => Some("utf8mb4"),
        63 => Some("binary"),
        _ => None,
    }
}

/// Charset names accepted by SET NAMES / SET CHARACTER SET.
pub fn charset_name_is_parse_safe(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "utf8mb4" | "utf8mb3" | "utf8" | "latin1" | "binary"
    )
}

#[cfg(test)]
mod parse_state_tests {
    use super::*;

    fn denied_reason(sql: &str) -> Option<&'static str> {
        match sql_mode_write(sql) {
            SqlModeWrite::Denied { reason, .. } => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn parse_affecting_flags_are_denied_in_every_allowed_spelling() {
        for sql in [
            "SET sql_mode='NO_BACKSLASH_ESCAPES'",
            "set sql_mode = 'NO_BACKSLASH_ESCAPES'",
            "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET LOCAL sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET sql_mode='STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES'",
            "SET sql_mode='ANSI_QUOTES'",
            "SET sql_mode='ANSI'",
            "SET sql_mode='PIPES_AS_CONCAT'",
            "SET sql_mode='HIGH_NOT_PRECEDENCE'",
            "SET sql_mode='IGNORE_SPACE'",
            "SET autocommit=1, sql_mode='IGNORE_SPACE'",
            "SET sql_mode := 'ANSI_QUOTES'",
            "/* lead */ SET sql_mode='NO_BACKSLASH_ESCAPES'",
            "SET@@sql_mode='ANSI_QUOTES'",
        ] {
            assert_eq!(
                denied_reason(sql),
                Some(DENY_PARSE_AFFECTING_SQL_MODE),
                "must deny: {sql}"
            );
        }
    }

    #[test]
    fn unresolved_values_are_denied_fail_closed() {
        for sql in [
            "SET sql_mode=CONCAT('NO_','BACKSLASH_ESCAPES')",
            "SET sql_mode=DEFAULT",
            "SET sql_mode=@@sql_mode",
            "SET @@session.sql_mode='ANSI_QUOTES'",
            "SET sql_mode='FUTURE_MODE_NAME'",
            "SET sql_mode='NO_BACKSLASH_ESCAPES",
            "/*!40101 SET sql_mode='ANSI_QUOTES' */",
        ] {
            assert!(
                denied_reason(sql).is_some(),
                "must deny, got {:?}",
                sql_mode_write(sql)
            );
        }
        assert_eq!(
            denied_reason("SET GLOBAL sql_mode='STRICT_TRANS_TABLES'"),
            Some(DENY_GLOBAL_SQL_MODE_WRITE)
        );
    }

    #[test]
    fn proven_parse_neutral_writes_stay_allowed() {
        for sql in [
            "SET sql_mode='STRICT_TRANS_TABLES'",
            "SET SESSION sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE'",
            "SET sql_mode='TRADITIONAL'",
            "SET sql_mode=''",
            "SET sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
            "SET sql_mode = 'ALLOW_INVALID_DATES'",
        ] {
            assert_eq!(
                sql_mode_write(sql),
                SqlModeWrite::ParseNeutral,
                "must stay allowed: {sql}"
            );
        }
    }

    #[test]
    fn statements_that_do_not_write_sql_mode_are_ignored() {
        for sql in [
            "SELECT sql_mode FROM mysql.settings WHERE name='ANSI_QUOTES'",
            "UPDATE cfg SET mode='ANSI_QUOTES'",
            "INSERT INTO cfg SET mode='ANSI_QUOTES'",
            "SHOW VARIABLES LIKE 'sql_mode'",
            "SELECT @@session.sql_mode",
            "SELECT * FROM t",
            "CALL set_sql_mode('x')",
            "SET @sql_mode='ANSI_QUOTES'",
            "SET autocommit=1",
        ] {
            assert_eq!(
                sql_mode_write(sql),
                SqlModeWrite::NotSqlModeWrite,
                "must not deny: {sql}"
            );
        }
    }

    #[test]
    fn prepared_sql_mode_text_is_scanned_one_level_deeper() {
        assert_eq!(
            denied_reason("PREPARE p FROM 'SET sql_mode=''ANSI_QUOTES'''"),
            Some(DENY_PARSE_AFFECTING_SQL_MODE)
        );
    }

    #[test]
    fn known_flag_sets_do_not_overlap() {
        assert!(PROVEN_PARSE_NEUTRAL_SQL_MODE_FLAGS
            .iter()
            .all(|flag| !PARSE_AFFECTING_SQL_MODE_FLAGS.contains(flag)));
        assert_eq!(
            denied_reason("SET sql_mode='NO_BACKSLASH_ESCAPES,UNKNOWN_8_5'"),
            Some(DENY_PARSE_AFFECTING_SQL_MODE)
        );
    }

    #[test]
    fn charset_family_covers_the_decodable_families_only() {
        for id in [45u8, 46, 224, 245, 247, 255] {
            assert_eq!(charset_family(id), Some("utf8mb4"), "id {id}");
        }
        for id in [33u8, 76, 83, 192, 215, 223] {
            assert_eq!(charset_family(id), Some("utf8mb3"), "id {id}");
        }
        for id in [5u8, 8, 15, 31, 47, 48, 49, 94] {
            assert_eq!(charset_family(id), Some("latin1"), "id {id}");
        }
        assert_eq!(charset_family(63), Some("binary"));
        // gbk=28, big5=1, sjis=13, ucs2=35, utf16=54, ascii=11, utf8mb3=32:
        // the relay cannot decode any of these as its own family.
        for id in [1u8, 2, 11, 13, 28, 30, 32, 35, 54, 56, 92, 96, 222] {
            assert_eq!(charset_family(id), None, "id {id} must be rejected");
        }
        assert!(charset_name_is_parse_safe("utf8mb4"));
        assert!(charset_name_is_parse_safe("LATIN1"));
        assert!(!charset_name_is_parse_safe("gbk"));
        assert!(!charset_name_is_parse_safe("ascii"));
    }
}
