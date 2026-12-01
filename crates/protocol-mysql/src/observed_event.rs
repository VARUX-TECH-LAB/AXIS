//! §6 Gözlem log şeması (audit chain değil) - yapısal, imzasız gözlem logu
//! JSON şeması:
//! {
//!   "direction": "client_to_server | server_to_client",
//!   "connection_phase": "...",
//!   "sequence_id": 0,
//!   "raw_command_byte": null,
//!   "recognized_command": "COM_QUERY | null",
//!   "payload_len": 0,
//!   "phase_violation": false,
//!   "unknown_command": false
//! }
//! Phase B'de audit event şemasına evrilecek.

use serde::{Deserialize, Serialize};

use crate::command::CommandCode;
use crate::connection_state::{ConnectionPhase, Direction};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedEvent {
    pub direction: String,
    pub connection_phase: String,
    pub sequence_id: u8,
    pub raw_command_byte: Option<u8>,
    pub recognized_command: Option<String>,
    pub payload_len: usize,
    /// extra: raw byte hex string for log readability (not in spec but helpful)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recognized_command_raw: Option<u8>,
    pub payload_len_raw: Option<usize>,
    pub phase_violation: bool,
    pub unknown_command: bool,
    /// For MFA tracking (extension beyond spec, useful for §2.2-2.3 evidence)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factor_attempt_count: Option<u32>,
    /// Per Part 02 §6.4: ordered list of plugins per factor
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_plugin_per_factor: Option<Vec<String>>,
    /// Was this packet a continuation fragment (payload_len == 0xFFFFFF)
    pub is_continuation: bool,
}

pub struct ObservedEventArgs {
    pub direction: Direction,
    pub phase: ConnectionPhase,
    pub sequence_id: u8,
    pub raw_command_byte: Option<u8>,
    pub recognized: Option<CommandCode>,
    pub payload_len: usize,
    pub phase_violation: bool,
    pub unknown_command: bool,
    pub factor_attempt_count: Option<u32>,
    pub auth_plugin_per_factor: Option<Vec<String>>,
    pub is_continuation: bool,
}

pub struct MinimalArgs {
    pub direction: Direction,
    pub phase: ConnectionPhase,
    pub sequence_id: u8,
    pub raw_command_byte: Option<u8>,
    pub recognized: Option<CommandCode>,
    pub payload_len: usize,
    pub phase_violation: bool,
    pub unknown_command: bool,
}

impl ObservedEvent {
    pub fn new(args: ObservedEventArgs) -> Self {
        Self::new_with_plugins(ObservedEventArgs {
            direction: args.direction,
            phase: args.phase,
            sequence_id: args.sequence_id,
            raw_command_byte: args.raw_command_byte,
            recognized: args.recognized,
            payload_len: args.payload_len,
            phase_violation: args.phase_violation,
            unknown_command: args.unknown_command,
            factor_attempt_count: args.factor_attempt_count,
            auth_plugin_per_factor: None,
            is_continuation: args.is_continuation,
        })
    }

    pub fn new_with_plugins(args: ObservedEventArgs) -> Self {
        let dir_str = match args.direction {
            Direction::ClientToServer => "client_to_server".to_string(),
            Direction::ServerToClient => "server_to_client".to_string(),
        };
        Self {
            direction: dir_str,
            connection_phase: args.phase.as_str().to_string(),
            sequence_id: args.sequence_id,
            raw_command_byte: args.raw_command_byte,
            recognized_command: args.recognized.map(|c| c.as_str().to_string()),
            payload_len: args.payload_len,
            recognized_command_raw: None,
            payload_len_raw: None,
            phase_violation: args.phase_violation,
            unknown_command: args.unknown_command,
            factor_attempt_count: args.factor_attempt_count,
            auth_plugin_per_factor: args.auth_plugin_per_factor,
            is_continuation: args.is_continuation,
        }
    }

    /// Spec-minimal constructor exactly matching §6 JSON (no extras)
    pub fn minimal(args: MinimalArgs) -> Self {
        Self::new(ObservedEventArgs {
            direction: args.direction,
            phase: args.phase,
            sequence_id: args.sequence_id,
            raw_command_byte: args.raw_command_byte,
            recognized: args.recognized,
            payload_len: args.payload_len,
            phase_violation: args.phase_violation,
            unknown_command: args.unknown_command,
            factor_attempt_count: None,
            auth_plugin_per_factor: None,
            is_continuation: false,
        })
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap()
    }
}

pub struct BuildObservedEventArgs<'a> {
    pub direction: Direction,
    pub phase: ConnectionPhase,
    pub packet_seq: u8,
    pub payload: &'a [u8],
    pub phase_violation: bool,
    pub factor_attempt_count: Option<u32>,
    pub auth_plugin_per_factor: Option<Vec<String>>,
    pub is_continuation: bool,
}

/// Build ObservedEvent from packet decode + state with plugins.
pub fn build_observed_event_with_plugins(args: BuildObservedEventArgs) -> ObservedEvent {
    let is_command_phase = args.phase == ConnectionPhase::CommandReady;
    let is_client_to_server = args.direction == Direction::ClientToServer;

    let (recognized, raw_byte, unknown) =
        if is_command_phase && is_client_to_server && !args.payload.is_empty() {
            let raw = args.payload[0];
            match CommandCode::from_byte(raw) {
                Some(cmd) => (Some(cmd), Some(raw), false),
                None => (None, Some(raw), true),
            }
        } else {
            (None, None, false)
        };

    let mut ev = ObservedEvent::new_with_plugins(ObservedEventArgs {
        direction: args.direction,
        phase: args.phase,
        sequence_id: args.packet_seq,
        raw_command_byte: raw_byte,
        recognized,
        payload_len: args.payload.len(),
        phase_violation: args.phase_violation,
        unknown_command: unknown,
        factor_attempt_count: args.factor_attempt_count,
        auth_plugin_per_factor: args.auth_plugin_per_factor,
        is_continuation: args.is_continuation,
    });
    ev.payload_len = args.payload.len();
    ev
}

/// Build ObservedEvent from packet decode + state.
///
pub fn build_observed_event(
    direction: Direction,
    phase: ConnectionPhase,
    packet_seq: u8,
    payload: &[u8],
    phase_violation: bool,
    factor_attempt_count: Option<u32>,
    is_continuation: bool,
) -> ObservedEvent {
    // Only interpret command byte when in CommandReady and direction is client->server and phase_violation false-ish.
    // But per spec, we always attempt to recognize command byte in command phase direction client->server.
    // For other phases, recognized_command stays null and unknown_command false (since command byte not applicable).
    // For unknown command in command phase, log unknown_command=true.

    let is_command_phase = phase == ConnectionPhase::CommandReady;
    let is_client_to_server = direction == Direction::ClientToServer;

    let (recognized, raw_byte, unknown) =
        if is_command_phase && is_client_to_server && !payload.is_empty() {
            let raw = payload[0];
            match CommandCode::from_byte(raw) {
                Some(cmd) => (Some(cmd), Some(raw), false),
                None => (None, Some(raw), true),
            }
        } else if is_command_phase && is_client_to_server && payload.is_empty() {
            (None, None, false)
        } else {
            // Not in command phase: command byte semantically meaningless, so null
            (None, None, false)
        };

    // For unexpected raw_byte outside command phase? Spec says raw_command_byte null in non-command phases.
    // So we keep null there even if payload[0] looks like command.

    let mut ev = ObservedEvent::new(ObservedEventArgs {
        direction,
        phase,
        sequence_id: packet_seq,
        raw_command_byte: raw_byte,
        recognized,
        payload_len: payload.len(),
        phase_violation,
        unknown_command: unknown,
        factor_attempt_count,
        auth_plugin_per_factor: None,
        is_continuation,
    });
    // Ensure payload_len matches spec name
    ev.payload_len = payload.len();
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_state::{ConnectionPhase, Direction};

    #[test]
    fn json_schema_matches_spec() {
        let ev = ObservedEvent::minimal(MinimalArgs {
            direction: Direction::ClientToServer,
            phase: ConnectionPhase::CommandReady,
            sequence_id: 0,
            raw_command_byte: Some(0x03),
            recognized: crate::command::CommandCode::from_byte(0x03),
            payload_len: 5,
            phase_violation: false,
            unknown_command: false,
        });
        let json = ev.to_json();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["direction"], "client_to_server");
        assert_eq!(v["connection_phase"], "CommandReady");
        assert_eq!(v["sequence_id"], 0);
        assert_eq!(v["raw_command_byte"], 3);
        assert_eq!(v["recognized_command"], "COM_QUERY");
        assert_eq!(v["payload_len"], 5);
        assert_eq!(v["phase_violation"], false);
        assert_eq!(v["unknown_command"], false);
    }

    #[test]
    fn unknown_command_flags() {
        let ev = build_observed_event(
            Direction::ClientToServer,
            ConnectionPhase::CommandReady,
            1,
            &[0x99, 0x00],
            false,
            None,
            false,
        );
        assert!(ev.unknown_command);
        assert_eq!(ev.recognized_command, None);
        assert_eq!(ev.raw_command_byte, Some(0x99));
    }

    #[test]
    fn non_command_phase_nulls_command() {
        let ev = build_observed_event(
            Direction::ServerToClient,
            ConnectionPhase::ServerHandshakeSent,
            0,
            &[0x03, 0x01, 0x02],
            false,
            None,
            false,
        );
        assert_eq!(ev.recognized_command, None);
        assert_eq!(ev.raw_command_byte, None);
        assert!(!ev.unknown_command);
    }

    #[test]
    fn server_to_client_never_unknown() {
        let ev = build_observed_event(
            Direction::ServerToClient,
            ConnectionPhase::CommandReady,
            0,
            &[0xFF, 0x00],
            false,
            None,
            false,
        );
        assert!(!ev.unknown_command);
        assert_eq!(ev.recognized_command, None);
    }
}
