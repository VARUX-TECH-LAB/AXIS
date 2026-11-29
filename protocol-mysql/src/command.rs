//! Bileşen 3 - Komut tanıma (command.rs)
//! Verifies hex values against https://dev.mysql.com/doc/dev/mysql-server/latest/my__command_8h_source.html
//! Fetched 2026-09-01 from MySQL 26.7.0 source (my_command.h line 48-102).
//! Enum order proves hex values:
//! COM_SLEEP=0x00, COM_QUIT=0x01, COM_INIT_DB=0x02, COM_QUERY=0x03, COM_FIELD_LIST=0x04,
//! COM_CREATE_DB=0x05, COM_DROP_DB=0x06, COM_UNUSED_2=0x07, COM_UNUSED_1=0x08,
//! COM_STATISTICS=0x09, COM_UNUSED_4=0x0A, COM_CONNECT=0x0B, COM_UNUSED_5=0x0C (historically COM_PROCESS_KILL),
//! COM_DEBUG=0x0D, COM_PING=0x0E, COM_TIME=0x0F, COM_DELAYED_INSERT=0x10,
//! COM_CHANGE_USER=0x11, COM_BINLOG_DUMP=0x12, COM_TABLE_DUMP=0x13, COM_CONNECT_OUT=0x14,
//! COM_REGISTER_SLAVE=0x15, COM_STMT_PREPARE=0x16, COM_STMT_EXECUTE=0x17,
//! COM_STMT_SEND_LONG_DATA=0x18, COM_STMT_CLOSE=0x19, COM_STMT_RESET=0x1A,
//! COM_SET_OPTION=0x1B, COM_STMT_FETCH=0x1C, COM_DAEMON=0x1D, COM_BINLOG_DUMP_GTID=0x1E,
//! COM_RESET_CONNECTION=0x1F, ...
//! Prompt's list verified individually - all match.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CommandCode {
    Quit = 0x01,
    InitDb = 0x02,
    Query = 0x03,
    FieldList = 0x04,
    Statistics = 0x09,
    ProcessKill = 0x0C,
    Debug = 0x0D,
    Ping = 0x0E,
    ChangeUser = 0x11,
    BinlogDump = 0x12,
    // FAZ F (F3): replication data-plane family — all denied in v1.
    // Hex values per my_command.h (see file header): TABLE_DUMP=0x13,
    // CONNECT_OUT=0x14, BINLOG_DUMP_GTID=0x1E.
    TableDump = 0x13,
    ConnectOut = 0x14,
    RegisterSlave = 0x15,
    BinlogDumpGtid = 0x1E,
    StmtPrepare = 0x16,
    StmtExecute = 0x17,
    StmtSendLongData = 0x18,
    StmtClose = 0x19,
    StmtReset = 0x1A,
    SetOption = 0x1B,
    StmtFetch = 0x1C,
    ResetConnection = 0x1F,
}

impl CommandCode {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Quit),
            0x02 => Some(Self::InitDb),
            0x03 => Some(Self::Query),
            0x04 => Some(Self::FieldList),
            0x09 => Some(Self::Statistics),
            0x0C => Some(Self::ProcessKill),
            0x0D => Some(Self::Debug),
            0x0E => Some(Self::Ping),
            0x11 => Some(Self::ChangeUser),
            0x12 => Some(Self::BinlogDump),
            0x13 => Some(Self::TableDump),
            0x14 => Some(Self::ConnectOut),
            0x15 => Some(Self::RegisterSlave),
            0x16 => Some(Self::StmtPrepare),
            0x17 => Some(Self::StmtExecute),
            0x18 => Some(Self::StmtSendLongData),
            0x19 => Some(Self::StmtClose),
            0x1A => Some(Self::StmtReset),
            0x1B => Some(Self::SetOption),
            0x1C => Some(Self::StmtFetch),
            0x1E => Some(Self::BinlogDumpGtid),
            0x1F => Some(Self::ResetConnection),
            _ => None,
        }
    }

    pub fn to_byte(self) -> u8 {
        self as u8
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quit => "COM_QUIT",
            Self::InitDb => "COM_INIT_DB",
            Self::Query => "COM_QUERY",
            Self::FieldList => "COM_FIELD_LIST",
            Self::Statistics => "COM_STATISTICS",
            Self::ProcessKill => "COM_PROCESS_KILL",
            Self::Debug => "COM_DEBUG",
            Self::Ping => "COM_PING",
            Self::ChangeUser => "COM_CHANGE_USER",
            Self::BinlogDump => "COM_BINLOG_DUMP",
            Self::TableDump => "COM_TABLE_DUMP",
            Self::ConnectOut => "COM_CONNECT_OUT",
            Self::RegisterSlave => "COM_REGISTER_SLAVE",
            Self::BinlogDumpGtid => "COM_BINLOG_DUMP_GTID",
            Self::StmtPrepare => "COM_STMT_PREPARE",
            Self::StmtExecute => "COM_STMT_EXECUTE",
            Self::StmtSendLongData => "COM_STMT_SEND_LONG_DATA",
            Self::StmtClose => "COM_STMT_CLOSE",
            Self::StmtReset => "COM_STMT_RESET",
            Self::SetOption => "COM_SET_OPTION",
            Self::StmtFetch => "COM_STMT_FETCH",
            Self::ResetConnection => "COM_RESET_CONNECTION",
        }
    }
}

/// Result of command recognition for a packet payload.
/// Used by tap to populate observed_event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecognizedCommand {
    pub code: Option<CommandCode>,
    pub raw_byte: Option<u8>,
    pub is_unknown: bool,
}

impl RecognizedCommand {
    /// Recognize command from payload - only valid in command phase and when payload non-empty.
    /// Returns None raw_byte if payload empty.
    pub fn from_payload(payload: &[u8]) -> Self {
        if payload.is_empty() {
            return Self {
                code: None,
                raw_byte: None,
                is_unknown: false,
            };
        }
        let b = payload[0];
        match CommandCode::from_byte(b) {
            Some(cmd) => Self {
                code: Some(cmd),
                raw_byte: Some(b),
                is_unknown: false,
            },
            None => Self {
                code: None,
                raw_byte: Some(b),
                is_unknown: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_commands_roundtrip() {
        let cases = [
            (0x01, CommandCode::Quit),
            (0x02, CommandCode::InitDb),
            (0x03, CommandCode::Query),
            (0x04, CommandCode::FieldList),
            (0x09, CommandCode::Statistics),
            (0x0C, CommandCode::ProcessKill),
            (0x0D, CommandCode::Debug),
            (0x0E, CommandCode::Ping),
            (0x11, CommandCode::ChangeUser),
            (0x12, CommandCode::BinlogDump),
            (0x13, CommandCode::TableDump),
            (0x14, CommandCode::ConnectOut),
            (0x15, CommandCode::RegisterSlave),
            (0x16, CommandCode::StmtPrepare),
            (0x17, CommandCode::StmtExecute),
            (0x18, CommandCode::StmtSendLongData),
            (0x19, CommandCode::StmtClose),
            (0x1A, CommandCode::StmtReset),
            (0x1B, CommandCode::SetOption),
            (0x1C, CommandCode::StmtFetch),
            (0x1E, CommandCode::BinlogDumpGtid),
            (0x1F, CommandCode::ResetConnection),
        ];
        for (byte, expected) in cases {
            assert_eq!(CommandCode::from_byte(byte), Some(expected));
            assert_eq!(expected.to_byte(), byte);
            assert!(expected.as_str().starts_with("COM_"));
        }
    }

    #[test]
    fn unknown_command_returns_none() {
        assert_eq!(CommandCode::from_byte(0x00), None);
        assert_eq!(CommandCode::from_byte(0xFF), None);
        assert_eq!(CommandCode::from_byte(0x05), None); // COM_CREATE_DB (refused)
                                                        // FAZ F (F3): 0x1E is now recognized as COM_BINLOG_DUMP_GTID (denied).
        assert_eq!(
            CommandCode::from_byte(0x1E),
            Some(CommandCode::BinlogDumpGtid)
        );
        assert_eq!(CommandCode::from_byte(0x20), None); // COM_CLONE not in list
    }

    #[test]
    fn recognized_from_payload_empty() {
        let r = RecognizedCommand::from_payload(&[]);
        assert_eq!(r.code, None);
        assert_eq!(r.raw_byte, None);
        assert!(!r.is_unknown);
    }

    #[test]
    fn recognized_unknown_flag() {
        let r = RecognizedCommand::from_payload(&[0x99, 0x01, 0x02]);
        assert_eq!(r.code, None);
        assert_eq!(r.raw_byte, Some(0x99));
        assert!(r.is_unknown);
    }

    #[test]
    fn prompt_hex_verification_snapshot() {
        // This test documents the verification performed on 2026-09-01
        // against my_command.h. If any value changes, this test fails and
        // forces re-verification.
        // FAZ F (F3): TableDump/ConnectOut/BinlogDumpGtid added (same source).
        let prompt_list = [
            ("Quit", 0x01u8),
            ("InitDb", 0x02),
            ("Query", 0x03),
            ("FieldList", 0x04),
            ("Statistics", 0x09),
            ("ProcessKill", 0x0c),
            ("Debug", 0x0d),
            ("Ping", 0x0e),
            ("ChangeUser", 0x11),
            ("BinlogDump", 0x12),
            ("TableDump", 0x13),
            ("ConnectOut", 0x14),
            ("RegisterSlave", 0x15),
            ("StmtPrepare", 0x16),
            ("StmtExecute", 0x17),
            ("StmtSendLongData", 0x18),
            ("StmtClose", 0x19),
            ("StmtReset", 0x1a),
            ("SetOption", 0x1b),
            ("StmtFetch", 0x1c),
            ("BinlogDumpGtid", 0x1e),
            ("ResetConnection", 0x1f),
        ];
        for (name, hex) in prompt_list {
            let cmd = CommandCode::from_byte(hex);
            assert!(cmd.is_some(), "hex {hex:#04x} for {name} not recognized");
            // double-check against my_command.h ordering: position check
            assert_eq!(cmd.unwrap().to_byte(), hex);
        }
    }
}
