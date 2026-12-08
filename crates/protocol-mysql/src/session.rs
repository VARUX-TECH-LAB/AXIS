//! MySQL Session State (Part 04)
//! Tracks active_database, charset, capabilities, etc.
//! Updates only after upstream success (Part 04 §13, §21).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MySqlSessionState {
    pub effective_capabilities: u32,
    pub client_capabilities: u32,
    pub server_capabilities: u32,
    pub charset_client: u8,
    pub active_database: Option<String>,
    pub character_set_client_str: String,
    pub sql_mode: String,
    pub autocommit: bool,
    pub transaction_active: bool,
}

// MySQL capability flag constants (from include/mysql_com.h)
pub const CLIENT_LONG_PASSWORD: u32 = 1;
pub const CLIENT_FOUND_ROWS: u32 = 1 << 1;
pub const CLIENT_LONG_FLAG: u32 = 1 << 2;
pub const CLIENT_CONNECT_WITH_DB: u32 = 1 << 3;
pub const CLIENT_NO_SCHEMA: u32 = 1 << 4;
pub const CLIENT_COMPRESS: u32 = 1 << 5;
pub const CLIENT_ODBC: u32 = 1 << 6;
pub const CLIENT_LOCAL_FILES: u32 = 1 << 7;
pub const CLIENT_IGNORE_SPACE: u32 = 1 << 8;
pub const CLIENT_PROTOCOL_41: u32 = 1 << 9;
pub const CLIENT_INTERACTIVE: u32 = 1 << 10;
pub const CLIENT_SSL: u32 = 1 << 11;
pub const CLIENT_IGNORE_SIGPIPE: u32 = 1 << 12;
pub const CLIENT_TRANSACTIONS: u32 = 1 << 13;
pub const CLIENT_RESERVED: u32 = 1 << 14;
pub const CLIENT_SECURE_CONNECTION: u32 = 1 << 15;
pub const CLIENT_MULTI_STATEMENTS: u32 = 1 << 16; // 65536
pub const CLIENT_MULTI_RESULTS: u32 = 1 << 17;
pub const CLIENT_PS_MULTI_RESULTS: u32 = 1 << 18;
pub const CLIENT_PLUGIN_AUTH: u32 = 1 << 19;
pub const CLIENT_CONNECT_ATTRS: u32 = 1 << 20;
pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 1 << 21;
pub const CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS: u32 = 1 << 22;
pub const CLIENT_SESSION_TRACK: u32 = 1 << 23;
pub const CLIENT_DEPRECATE_EOF: u32 = 1 << 24;

impl Default for MySqlSessionState {
    fn default() -> Self {
        Self {
            effective_capabilities: 0,
            client_capabilities: 0,
            server_capabilities: 0,
            charset_client: 45, // utf8mb4_general_ci default
            active_database: None,
            character_set_client_str: "utf8mb4".to_string(),
            sql_mode: String::new(),
            autocommit: true,
            transaction_active: false,
        }
    }
}

impl MySqlSessionState {
    pub fn is_multi_statements_enabled(&self) -> bool {
        (self.effective_capabilities & CLIENT_MULTI_STATEMENTS) != 0
    }

    pub fn set_effective_capabilities(
        &mut self,
        client_caps: u32,
        server_caps: u32,
        allowed_caps: u32,
    ) {
        self.client_capabilities = client_caps;
        self.server_capabilities = server_caps;
        self.effective_capabilities = client_caps & server_caps & allowed_caps;
    }

    /// Update charset only after upstream success
    pub fn apply_charset_update(&mut self, new_charset: u8, new_str: String) {
        self.charset_client = new_charset;
        self.character_set_client_str = new_str;
    }

    pub fn apply_database_update(&mut self, new_db: String) {
        self.active_database = Some(new_db);
    }

    /// Unified scope transition (Part 04 §13) — used by both COM_INIT_DB and USE db
    /// MUST only be called after upstream success.
    pub fn apply_scope_transition(&mut self, new_db: String) {
        self.active_database = Some(new_db);
    }

    pub fn apply_sql_mode_update(&mut self, new_mode: String) {
        self.sql_mode = new_mode;
    }

    pub fn apply_autocommit_update(&mut self, val: bool) {
        self.autocommit = val;
        if val {
            // enabling autocommit implicitly commits active transaction (MySQL behavior)
            self.transaction_active = false;
        }
    }

    pub fn apply_transaction_begin(&mut self) {
        self.transaction_active = true;
    }

    pub fn apply_transaction_commit(&mut self) {
        self.transaction_active = false;
    }

    pub fn apply_transaction_rollback(&mut self) {
        self.transaction_active = false;
    }

    /// COM_RESET_CONNECTION semantics (Part 04 §22)
    pub fn reset_for_com_reset_connection(&mut self) {
        self.active_database = None;
        self.charset_client = 45;
        self.character_set_client_str = "utf8mb4".to_string();
        self.sql_mode.clear();
        self.autocommit = true;
        self.transaction_active = false;
    }

    pub fn charset_name(&self) -> &str {
        &self.character_set_client_str
    }
}

/// Parse HandshakeResponse to extract capabilities, max packet, charset, username, db
/// Payload structure (Protocol::HandshakeResponse41):
/// 4 bytes capability_flags (lower 2 + upper 2 as 4 LE)
/// 4 bytes max_packet_size
/// 1 byte charset
/// 23 bytes reserved (all 0)
/// then username null-terminated, then auth data, then db if CLIENT_CONNECT_WITH_DB
pub fn parse_handshake_response(payload: &[u8]) -> Option<(u32, u8, Option<String>)> {
    if payload.len() < 9 + 23 {
        return None;
    }
    let caps = (payload[0] as u32)
        | ((payload[1] as u32) << 8)
        | ((payload[2] as u32) << 16)
        | ((payload[3] as u32) << 24);
    let charset = payload[8];
    let has_db = (caps & CLIENT_CONNECT_WITH_DB) != 0;
    // Find username end (after 4+4+1+23 =32)
    let mut pos = 32;
    // username null-terminated
    let username_end = payload[pos..].iter().position(|&b| b == 0)?;
    pos += username_end + 1;
    if pos >= payload.len() {
        return Some((caps, charset, None));
    }
    // auth data: length-encoded or 1-byte len?
    // For CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, it's lenenc, otherwise 1 byte
    // Simplified: skip auth data
    // We need to parse auth len
    let auth_len = if (caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        // lenenc
        let (len, consumed) = parse_lenenc(&payload[pos..])?;
        pos = pos.checked_add(consumed)?.checked_add(len)?;
        if pos > payload.len() {
            return None;
        }
        len
    } else if (caps & CLIENT_SECURE_CONNECTION) != 0 {
        let len = payload[pos] as usize;
        pos = pos.checked_add(1)?.checked_add(len)?;
        if pos > payload.len() {
            return None;
        }
        len
    } else {
        // auth data is null-terminated
        let end = payload[pos..].iter().position(|&b| b == 0)?;
        pos += end + 1;
        0
    };
    let _ = auth_len;
    if has_db && pos < payload.len() {
        let db_end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(payload.len() - pos);
        let db_bytes = &payload[pos..pos + db_end];
        let db = String::from_utf8_lossy(db_bytes).to_string();
        if db.is_empty() {
            Some((caps, charset, None))
        } else {
            Some((caps, charset, Some(db)))
        }
    } else {
        Some((caps, charset, None))
    }
}

fn parse_lenenc(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }
    match data[0] {
        0xFB => Some((0, 1)), // NULL
        0xFC => {
            if data.len() < 3 {
                return None;
            }
            let len = (data[1] as usize) | ((data[2] as usize) << 8);
            Some((len, 3))
        }
        0xFD => {
            if data.len() < 4 {
                return None;
            }
            let len = (data[1] as usize) | ((data[2] as usize) << 8) | ((data[3] as usize) << 16);
            Some((len, 4))
        }
        0xFE => {
            if data.len() < 9 {
                return None;
            }
            let len = (data[1] as usize)
                | ((data[2] as usize) << 8)
                | ((data[3] as usize) << 16)
                | ((data[4] as usize) << 24)
                | ((data[5] as usize) << 32)
                | ((data[6] as usize) << 40)
                | ((data[7] as usize) << 48)
                | ((data[8] as usize) << 56);
            Some((len, 9))
        }
        b if b < 0xFB => Some((b as usize, 1)),
        _ => None,
    }
}

/// Charset ID to name mapping (partial)
pub fn charset_id_to_name(id: u8) -> &'static str {
    match id {
        8 => "latin1",
        33 => "utf8mb3",
        45 => "utf8mb4",
        63 => "binary",
        255 => "utf8mb4_0900_ai_ci",
        _ => "utf8mb4",
    }
}

pub fn charset_name_to_id(name: &str) -> Option<u8> {
    match name.to_ascii_lowercase().as_str() {
        "latin1" | "latin1_swedish_ci" => Some(8),
        "utf8" | "utf8mb3" | "utf8_general_ci" => Some(33),
        "utf8mb4" | "utf8mb4_general_ci" | "utf8mb4_0900_ai_ci" => Some(45),
        "binary" => Some(63),
        _ => None,
    }
}

/// Parse SET NAMES statement. Returns (charset_id, normalized_name) if matched.
pub fn parse_set_names(sql: &str) -> Option<(u8, String)> {
    let lower = sql.trim().to_ascii_lowercase();
    // must start with "set names"
    if !lower.starts_with("set names") {
        return None;
    }
    // Extract token after "set names"
    let rest = sql.trim()[9..].trim(); // "set names" = 9 chars
                                       // rest may start with charset name, optionally quoted
    let charset_token = rest.split_whitespace().next()?;
    let cleaned = charset_token
        .trim_matches(|c| c == '\'' || c == '"' || c == '`' || c == ';' || c == ',')
        .trim();
    // handle cases like "SET NAMES 'latin1'" or "SET NAMES latin1 COLLATE ..."
    let name_lower = cleaned.to_ascii_lowercase();
    // Remove collation suffix if present? We only need charset part before underscore handling? Keep as is for mapping
    // For mapping, try direct then try stripping after '_'? Better try direct first then prefix
    if let Some(id) = charset_name_to_id(&name_lower) {
        return Some((id, name_lower));
    }
    // Try stripping collation suffix: e.g., "utf8mb4_0900_ai_ci" already mapped, but "latin1_swedish_ci" not mapped as stripped
    // Already handled via direct. Fallback: extract prefix before '_'
    let prefix = name_lower.split('_').next().unwrap_or(&name_lower);
    if let Some(id) = charset_name_to_id(prefix) {
        return Some((id, prefix.to_string()));
    }
    None
}

pub fn parse_set_character_set(sql: &str) -> Option<(u8, String)> {
    let lower = sql.trim().to_ascii_lowercase();
    if lower.starts_with("set character set") {
        let rest = sql.trim()[17..].trim(); // "set character set" 17
        let token = rest.split_whitespace().next()?;
        let cleaned =
            token.trim_matches(|c| c == '\'' || c == '"' || c == '`' || c == ';' || c == ',');
        let name_lower = cleaned.to_ascii_lowercase();
        if let Some(id) = charset_name_to_id(&name_lower) {
            return Some((id, name_lower));
        }
        let prefix = name_lower.split('_').next().unwrap_or(&name_lower);
        if let Some(id) = charset_name_to_id(prefix) {
            return Some((id, prefix.to_string()));
        }
    } else if lower.starts_with("set charset") {
        let rest = sql.trim()[11..].trim(); // "set charset" 11
        let token = rest.split_whitespace().next()?;
        let cleaned =
            token.trim_matches(|c| c == '\'' || c == '"' || c == '`' || c == ';' || c == ',');
        let name_lower = cleaned.to_ascii_lowercase();
        if let Some(id) = charset_name_to_id(&name_lower) {
            return Some((id, name_lower));
        }
        let prefix = name_lower.split('_').next().unwrap_or(&name_lower);
        if let Some(id) = charset_name_to_id(prefix) {
            return Some((id, prefix.to_string()));
        }
    }
    None
}

pub fn parse_sql_mode(sql: &str) -> Option<String> {
    let lower = sql.to_ascii_lowercase();
    if !lower.contains("sql_mode") {
        return None;
    }
    // Must be a SET statement
    if !lower.trim_start().starts_with("set ") {
        return None;
    }
    // Find '=' after sql_mode
    let eq_pos = sql.find('=')?;
    let after = sql[eq_pos + 1..].trim();
    // Remove trailing ; and surrounding quotes
    let mut mode = after.trim_end_matches([';', ' ']).to_string();
    // Strip outer quotes if any
    if (mode.starts_with('\'') && mode.ends_with('\''))
        || (mode.starts_with('"') && mode.ends_with('"'))
    {
        mode = mode[1..mode.len() - 1].to_string();
    }
    Some(mode)
}

pub fn parse_autocommit(sql: &str) -> Option<bool> {
    let lower = sql.trim().to_ascii_lowercase();
    if !lower.contains("autocommit") {
        return None;
    }
    if !lower.starts_with("set ") {
        return None;
    }
    let eq_pos = sql.find('=')?;
    let after = sql[eq_pos + 1..]
        .trim()
        .trim_end_matches([';', ' '])
        .trim_matches(|c| c == '\'' || c == '"');
    let val_lower = after.to_ascii_lowercase();
    match val_lower.as_str() {
        "1" | "on" | "true" => Some(true),
        "0" | "off" | "false" => Some(false),
        _ => None,
    }
}

pub fn is_begin_statement(sql: &str) -> bool {
    let lower = sql.trim().to_ascii_lowercase();
    lower.starts_with("begin")
        && (lower.len() == 5
            || matches!(
                lower.as_bytes().get(5),
                Some(b' ') | Some(b'\t') | Some(b';') | Some(b'\n')
            ))
        || lower.starts_with("start transaction")
}

pub fn is_commit_statement(sql: &str) -> bool {
    let lower = sql.trim().to_ascii_lowercase();
    lower.starts_with("commit")
        && (lower.len() == 6
            || matches!(
                lower.as_bytes().get(6),
                Some(b' ') | Some(b'\t') | Some(b';') | Some(b'\n')
            ))
}

pub fn is_rollback_statement(sql: &str) -> bool {
    let lower = sql.trim().to_ascii_lowercase();
    lower.starts_with("rollback")
        && (lower.len() == 8
            || matches!(
                lower.as_bytes().get(8),
                Some(b' ') | Some(b'\t') | Some(b';') | Some(b'\n')
            ))
}

pub fn is_use_statement(sql: &str) -> Option<String> {
    let lower = sql.trim().to_ascii_lowercase();
    if !lower.starts_with("use ") {
        return None;
    }
    let rest = sql.trim()[4..].trim();
    if rest.is_empty() {
        return None;
    }
    let db = rest
        .trim_matches(|c| c == '`' || c == '"' || c == '\'' || c == ';' || c == ' ')
        .trim();
    // also need to handle db with backticks and directives? take first token
    let db_token = db.split_whitespace().next().unwrap_or(db);
    let cleaned = db_token.trim_matches(|c| c == '`' || c == '"' || c == '\'' || c == ';');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handshake_response_basic() {
        // Build minimal payload: caps with CONNECT_WITH_DB, charset 45, reserved, username, auth, db
        let mut payload = Vec::new();
        let caps: u32 = CLIENT_PROTOCOL_41
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PLUGIN_AUTH
            | CLIENT_SECURE_CONNECTION;
        payload.extend_from_slice(&caps.to_le_bytes());
        payload.extend_from_slice(&[0, 0, 0, 0]); // max packet
        payload.push(45); // charset utf8mb4
        payload.extend_from_slice(&[0; 23]); // reserved
        payload.extend_from_slice(b"testuser\x00");
        payload.push(0); // auth len 0
        payload.extend_from_slice(b"testdb\x00");
        let (parsed_caps, charset, db) = parse_handshake_response(&payload).unwrap();
        assert_eq!(parsed_caps, caps);
        assert_eq!(charset, 45);
        assert_eq!(db, Some("testdb".to_string()));
    }

    #[test]
    fn multi_statements_flag() {
        let mut s = MySqlSessionState {
            effective_capabilities: CLIENT_MULTI_STATEMENTS,
            ..Default::default()
        };
        assert!(s.is_multi_statements_enabled());
        s.effective_capabilities = 0;
        assert!(!s.is_multi_statements_enabled());
    }
}
