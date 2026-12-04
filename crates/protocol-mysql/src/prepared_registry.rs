//! Prepared Statement Registry (per session) - protocol-mysql/src/prepared_registry.rs
//! Implements spec 3.1

use std::collections::HashMap;
use std::time::Instant;

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MySqlColumnType {
    Decimal = 0,
    Tiny = 1,
    Short = 2,
    Long = 3,
    Float = 4,
    Double = 5,
    Null = 6,
    Timestamp = 7,
    LongLong = 8,
    Int24 = 9,
    Date = 10,
    Time = 11,
    DateTime = 12,
    Year = 13,
    NewDate = 14,
    VarString = 15,
    Bit = 16,
    Timestamp2 = 17,
    DateTime2 = 18,
    Time2 = 19,
    Json = 245,
    NewDecimal = 246,
    Enum = 247,
    Set = 248,
    TinyBlob = 249,
    MediumBlob = 250,
    LongBlob = 251,
    Blob = 252,
    VarString2 = 253,
    String = 254,
    Geometry = 255,
}

impl MySqlColumnType {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Decimal),
            1 => Some(Self::Tiny),
            2 => Some(Self::Short),
            3 => Some(Self::Long),
            4 => Some(Self::Float),
            5 => Some(Self::Double),
            6 => Some(Self::Null),
            7 => Some(Self::Timestamp),
            8 => Some(Self::LongLong),
            9 => Some(Self::Int24),
            10 => Some(Self::Date),
            11 => Some(Self::Time),
            12 => Some(Self::DateTime),
            13 => Some(Self::Year),
            14 => Some(Self::NewDate),
            15 => Some(Self::VarString),
            16 => Some(Self::Bit),
            17 => Some(Self::Timestamp2),
            18 => Some(Self::DateTime2),
            19 => Some(Self::Time2),
            245 => Some(Self::Json),
            246 => Some(Self::NewDecimal),
            247 => Some(Self::Enum),
            248 => Some(Self::Set),
            249 => Some(Self::TinyBlob),
            250 => Some(Self::MediumBlob),
            251 => Some(Self::LongBlob),
            252 => Some(Self::Blob),
            253 => Some(Self::VarString2),
            254 => Some(Self::String),
            255 => Some(Self::Geometry),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Decimal => "DECIMAL",
            Self::Tiny => "TINY",
            Self::Short => "SHORT",
            Self::Long => "LONG",
            Self::Float => "FLOAT",
            Self::Double => "DOUBLE",
            Self::Null => "NULL",
            Self::Timestamp => "TIMESTAMP",
            Self::LongLong => "LONGLONG",
            Self::Int24 => "INT24",
            Self::Date => "DATE",
            Self::Time => "TIME",
            Self::DateTime => "DATETIME",
            Self::Year => "YEAR",
            Self::NewDate => "NEWDATE",
            Self::VarString => "VAR_STRING",
            Self::Bit => "BIT",
            Self::Timestamp2 => "TIMESTAMP2",
            Self::DateTime2 => "DATETIME2",
            Self::Time2 => "TIME2",
            Self::Json => "JSON",
            Self::NewDecimal => "NEWDECIMAL",
            Self::Enum => "ENUM",
            Self::Set => "SET",
            Self::TinyBlob => "TINYBLOB",
            Self::MediumBlob => "MEDIUMBLOB",
            Self::LongBlob => "LONGBLOB",
            Self::Blob => "BLOB",
            Self::VarString2 => "VAR_STRING",
            Self::String => "STRING",
            Self::Geometry => "GEOMETRY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionScopeSnapshot {
    pub active_database: Option<String>,
    pub charset_client: u8,
    pub character_set_client_str: String,
    /// Faz 6.3B: `sql_mode` changes how the server parses and coerces the
    /// statement, so a PREPARE-to-EXECUTE change is scope drift. Empty means
    /// the server default AXIS has not observed being changed.
    pub sql_mode: String,
    pub prepared_at_seq: u8,
}

impl Default for SessionScopeSnapshot {
    fn default() -> Self {
        Self {
            active_database: None,
            charset_client: 45,
            character_set_client_str: "utf8mb4".to_string(),
            sql_mode: String::new(),
            prepared_at_seq: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedStatementEntry {
    pub statement_id: u32,
    pub canonical_sql: String,
    pub parameter_count: u16,
    pub parameter_types: Vec<MySqlColumnType>,
    pub column_count: u16,
    pub prepared_at: Instant,
    pub session_scope_snapshot: SessionScopeSnapshot,
    /// For long data accumulation
    pub long_data: std::collections::HashMap<u16, Vec<u8>>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("registry full: max {max} entries")]
    Full { max: usize },
    #[error("statement not found: {id}")]
    NotFound { id: u32 },
    #[error("invalid statement id")]
    InvalidId,
}

/// Only an existing, permitted prepare can authorize a long-data frame.
#[derive(Debug)]
pub struct LongDataPermit {
    bytes: Vec<u8>,
    session_id: String,
    seq: u64,
}
impl LongDataPermit {
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

pub struct PreparedRegistry {
    entries: HashMap<u32, PreparedStatementEntry>,
    max_entries: usize,
    authorized: std::collections::HashSet<u32>,
}

impl Default for PreparedRegistry {
    fn default() -> Self {
        Self::new(256)
    }
}

impl PreparedRegistry {
    pub(crate) fn mint_long_data(
        &self,
        bytes: Vec<u8>,
        permits: &mut axis_policy::gate::PermitSession,
    ) -> std::io::Result<LongDataPermit> {
        let denied = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "long data requires an existing permitted prepare",
            )
        };
        if bytes.len() < 11 {
            return Err(denied());
        }
        let length = bytes[0] as usize | ((bytes[1] as usize) << 8) | ((bytes[2] as usize) << 16);
        if length + 4 != bytes.len() || bytes[4] != 0x18 {
            return Err(denied());
        }
        let id = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        if !self.entries.contains_key(&id) || !self.prepare_was_permitted(id) {
            return Err(denied());
        }
        let seq = permits
            .reserve_sequence()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(LongDataPermit {
            bytes,
            session_id: permits.session_id().to_owned(),
            seq,
        })
    }

    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            authorized: Default::default(),
            max_entries,
        }
    }

    pub fn insert(&mut self, entry: PreparedStatementEntry) -> Result<(), RegistryError> {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&entry.statement_id)
        {
            return Err(RegistryError::Full {
                max: self.max_entries,
            });
        }
        self.authorized.remove(&entry.statement_id);
        self.entries.insert(entry.statement_id, entry);
        Ok(())
    }

    pub(crate) fn insert_authorized(
        &mut self,
        entry: PreparedStatementEntry,
    ) -> Result<(), RegistryError> {
        let id = entry.statement_id;
        self.insert(entry)?;
        self.authorized.insert(id);
        Ok(())
    }
    pub(crate) fn prepare_was_permitted(&self, id: u32) -> bool {
        self.authorized.contains(&id)
    }

    pub fn get(&self, id: u32) -> Option<&PreparedStatementEntry> {
        self.entries.get(&id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut PreparedStatementEntry> {
        self.entries.get_mut(&id)
    }

    pub fn remove(&mut self, id: u32) -> Option<PreparedStatementEntry> {
        self.authorized.remove(&id);
        self.entries.remove(&id)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.authorized.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, id: u32) -> bool {
        self.entries.contains_key(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(id: u32) -> PreparedStatementEntry {
        PreparedStatementEntry {
            statement_id: id,
            canonical_sql: format!("SELECT * FROM t WHERE id = ? -- {}", id),
            parameter_count: 1,
            parameter_types: vec![MySqlColumnType::Long],
            column_count: 0,
            prepared_at: Instant::now(),
            session_scope_snapshot: SessionScopeSnapshot::default(),
            long_data: HashMap::new(),
        }
    }

    #[test]
    fn long_data_mint_requires_existing_authorized_prepare_without_consuming_failure_seq() {
        use axis_policy::gate::{PermitEpochs, PermitSession};
        let mut permits = PermitSession::new(
            "s",
            PermitEpochs {
                policy: 0,
                session_state: 0,
            },
        );
        let mut registry = PreparedRegistry::new(8);
        let raw = crate::framing::encode_packet(&[0x18, 7, 0, 0, 0, 0, 0, b'x'], 0);
        assert!(registry.mint_long_data(raw.clone(), &mut permits).is_err());
        registry.insert(make_entry(7)).unwrap();
        assert!(registry.mint_long_data(raw.clone(), &mut permits).is_err());
        registry.insert_authorized(make_entry(7)).unwrap();
        assert!(registry
            .mint_long_data(
                crate::framing::encode_packet(b"\x03SELECT 1", 0),
                &mut permits
            )
            .is_err());
        let permit = registry.mint_long_data(raw.clone(), &mut permits).unwrap();
        assert_eq!(permit.seq(), 1);
        assert_eq!(permit.into_bytes(), raw);
        registry.remove(7);
        assert!(registry
            .mint_long_data(
                crate::framing::encode_packet(&[0x18, 7, 0, 0, 0, 0, 0], 0),
                &mut permits
            )
            .is_err());
        println!("LONG_DATA_AUTHORITY unknown_id=deny unapproved_prepare=deny wrong_command=deny permitted_prepare=permit removed_id=deny failure_advances_seq=false");
    }

    #[test]
    fn insert_get_remove() {
        let mut reg = PreparedRegistry::new(10);
        reg.insert(make_entry(1)).unwrap();
        assert_eq!(reg.len(), 1);
        assert!(reg.get(1).is_some());
        assert_eq!(
            reg.get(1).unwrap().canonical_sql,
            "SELECT * FROM t WHERE id = ? -- 1"
        );
        let removed = reg.remove(1).unwrap();
        assert_eq!(removed.statement_id, 1);
        assert!(reg.get(1).is_none());
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn clear() {
        let mut reg = PreparedRegistry::new(10);
        reg.insert(make_entry(1)).unwrap();
        reg.insert(make_entry(2)).unwrap();
        reg.clear();
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn max_capacity() {
        let mut reg = PreparedRegistry::new(2);
        reg.insert(make_entry(1)).unwrap();
        reg.insert(make_entry(2)).unwrap();
        let err = reg.insert(make_entry(3)).unwrap_err();
        assert_eq!(err, RegistryError::Full { max: 2 });
        // Updating existing should not fail
        reg.insert(make_entry(1)).unwrap();
        assert_eq!(reg.len(), 2);
    }
}
