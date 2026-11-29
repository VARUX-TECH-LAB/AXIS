use std::fmt;

use sha2::{Digest, Sha256};

use super::MAX_BIND_PARAMETER_BYTES;
use crate::gate::ast_normalizer::strict_utf8_to_string;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedProtocolError {
    reason: String,
}

impl ExtendedProtocolError {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for ExtendedProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ExtendedProtocolError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseMessage {
    pub statement_name: String,
    pub sql_template: String,
    pub parameter_type_oids: Vec<u32>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum BoundParameterBytes {
    Null,
    Value { format_code: i16, bytes: Vec<u8> },
}

impl fmt::Debug for BoundParameterBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Value { format_code, bytes } => f
                .debug_struct("Value")
                .field("format_code", format_code)
                .field("len", &bytes.len())
                .field("bytes", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMessage {
    pub portal_name: String,
    pub statement_name: String,
    pub parameter_format_codes: Vec<i16>,
    pub parameter_count: usize,
    pub total_parameter_bytes: usize,
    pub parameter_hashes: Vec<Option<String>>,
    pub parameter_values: Vec<BoundParameterBytes>,
    pub parameters_hash: String,
    pub result_format_codes: Vec<i16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteMessage {
    pub portal_name: String,
    pub max_rows: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescribeTarget {
    Statement(String),
    Portal(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseTarget {
    Statement(String),
    Portal(String),
}

pub fn decode_parse_payload(payload: &[u8]) -> Result<ParseMessage, ExtendedProtocolError> {
    let mut cursor = Cursor::new(payload);
    let statement_name = cursor.read_cstring("parse_statement_name")?;
    let sql_template = cursor.read_cstring("parse_sql_template")?;
    let param_count = cursor.read_u16("parse_parameter_count")? as usize;
    let mut parameter_type_oids = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        parameter_type_oids.push(cursor.read_u32("parse_parameter_type_oid")?);
    }
    cursor.finish()?;
    Ok(ParseMessage {
        statement_name,
        sql_template,
        parameter_type_oids,
    })
}

pub fn decode_bind_payload(payload: &[u8]) -> Result<BindMessage, ExtendedProtocolError> {
    decode_bind_payload_with_limit(payload, MAX_BIND_PARAMETER_BYTES)
}

pub fn decode_bind_payload_with_limit(
    payload: &[u8],
    max_parameter_bytes: usize,
) -> Result<BindMessage, ExtendedProtocolError> {
    let mut cursor = Cursor::new(payload);
    let portal_name = cursor.read_cstring("bind_portal_name")?;
    let statement_name = cursor.read_cstring("bind_statement_name")?;

    let format_count = cursor.read_u16("bind_parameter_format_count")? as usize;
    let mut parameter_format_codes = Vec::with_capacity(format_count);
    for _ in 0..format_count {
        let code = cursor.read_i16("bind_parameter_format_code")?;
        validate_format_code(code, "invalid_bind_parameter_format_code")?;
        parameter_format_codes.push(code);
    }

    let parameter_count = cursor.read_u16("bind_parameter_count")? as usize;
    if !matches!(format_count, 0 | 1) && format_count != parameter_count {
        return Err(ExtendedProtocolError::new(
            "bind_parameter_format_count_mismatch",
        ));
    }
    let mut parameter_hashes = Vec::with_capacity(parameter_count);
    let mut parameter_values = Vec::with_capacity(parameter_count);
    let mut total_parameter_bytes = 0usize;
    let mut combined = Sha256::new();
    combined.update((parameter_count as u64).to_be_bytes());

    for index in 0..parameter_count {
        combined.update((index as u64).to_be_bytes());
        let len = cursor.read_i32("bind_parameter_length")?;
        if len == -1 {
            combined.update(b"NULL");
            parameter_hashes.push(None);
            parameter_values.push(BoundParameterBytes::Null);
            continue;
        }
        if len < -1 {
            return Err(ExtendedProtocolError::new("invalid_bind_parameter_length"));
        }
        let value = cursor.read_bytes(len as usize, "bind_parameter_value")?;
        total_parameter_bytes = total_parameter_bytes
            .checked_add(value.len())
            .ok_or_else(|| ExtendedProtocolError::new("bind_parameter_payload_too_large"))?;
        if total_parameter_bytes > max_parameter_bytes {
            return Err(ExtendedProtocolError::new(
                "bind_parameter_payload_too_large",
            ));
        }
        if parameter_format_for(&parameter_format_codes, index) == 0 {
            validate_text_parameter(value)?;
        }
        combined.update((len as u32).to_be_bytes());
        combined.update(value);
        parameter_hashes.push(Some(stable_hash(value)));
        parameter_values.push(BoundParameterBytes::Value {
            format_code: parameter_format_for(&parameter_format_codes, index),
            bytes: value.to_vec(),
        });
    }
    let parameters_hash = format!("sha256:{:x}", combined.finalize());

    let result_format_count = cursor.read_u16("bind_result_format_count")? as usize;
    let mut result_format_codes = Vec::with_capacity(result_format_count);
    for _ in 0..result_format_count {
        let code = cursor.read_i16("bind_result_format_code")?;
        validate_format_code(code, "invalid_bind_result_format_code")?;
        result_format_codes.push(code);
    }
    cursor.finish()?;

    Ok(BindMessage {
        portal_name,
        statement_name,
        parameter_format_codes,
        parameter_count,
        total_parameter_bytes,
        parameter_hashes,
        parameter_values,
        parameters_hash,
        result_format_codes,
    })
}

pub fn decode_execute_payload(payload: &[u8]) -> Result<ExecuteMessage, ExtendedProtocolError> {
    let mut cursor = Cursor::new(payload);
    let portal_name = cursor.read_cstring("execute_portal_name")?;
    let max_rows = cursor.read_i32("execute_max_rows")?;
    cursor.finish()?;
    Ok(ExecuteMessage {
        portal_name,
        max_rows,
    })
}

pub fn decode_describe_payload(payload: &[u8]) -> Result<DescribeTarget, ExtendedProtocolError> {
    let mut cursor = Cursor::new(payload);
    let kind = cursor.read_u8("describe_target_kind")?;
    let name = cursor.read_cstring("describe_target_name")?;
    cursor.finish()?;
    match kind {
        b'S' => Ok(DescribeTarget::Statement(name)),
        b'P' => Ok(DescribeTarget::Portal(name)),
        _ => Err(ExtendedProtocolError::new("invalid_describe_target_kind")),
    }
}

pub fn decode_close_payload(payload: &[u8]) -> Result<CloseTarget, ExtendedProtocolError> {
    let mut cursor = Cursor::new(payload);
    let kind = cursor.read_u8("close_target_kind")?;
    let name = cursor.read_cstring("close_target_name")?;
    cursor.finish()?;
    match kind {
        b'S' => Ok(CloseTarget::Statement(name)),
        b'P' => Ok(CloseTarget::Portal(name)),
        _ => Err(ExtendedProtocolError::new("invalid_close_target_kind")),
    }
}

pub fn build_execute_frame(portal_name: &str, max_rows: i32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(portal_name.len() + 1 + 4);
    payload.extend_from_slice(portal_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&max_rows.to_be_bytes());
    build_frontend_frame(b'E', &payload)
}

#[cfg(test)]
pub fn build_parse_frame(statement_name: &str, sql_template: &str, oids: &[u32]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(statement_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(sql_template.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&(oids.len() as u16).to_be_bytes());
    for oid in oids {
        payload.extend_from_slice(&oid.to_be_bytes());
    }
    build_frontend_frame(b'P', &payload)
}

#[cfg(test)]
pub fn build_bind_frame(
    portal_name: &str,
    statement_name: &str,
    parameter_format_codes: &[i16],
    parameters: &[Option<&[u8]>],
    result_format_codes: &[i16],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(portal_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(statement_name.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&(parameter_format_codes.len() as u16).to_be_bytes());
    for code in parameter_format_codes {
        payload.extend_from_slice(&code.to_be_bytes());
    }
    payload.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    for parameter in parameters {
        match parameter {
            Some(value) => {
                payload.extend_from_slice(&(value.len() as i32).to_be_bytes());
                payload.extend_from_slice(value);
            }
            None => payload.extend_from_slice(&(-1i32).to_be_bytes()),
        }
    }
    payload.extend_from_slice(&(result_format_codes.len() as u16).to_be_bytes());
    for code in result_format_codes {
        payload.extend_from_slice(&code.to_be_bytes());
    }
    build_frontend_frame(b'B', &payload)
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "Describe-portal framing remains available to protocol tests and preserves exact PostgreSQL wire semantics"
)]
pub fn build_describe_portal_frame(portal_name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'P');
    payload.extend_from_slice(portal_name.as_bytes());
    payload.push(0);
    build_frontend_frame(b'D', &payload)
}

#[cfg(test)]
pub fn build_close_portal_frame(portal_name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'P');
    payload.extend_from_slice(portal_name.as_bytes());
    payload.push(0);
    build_frontend_frame(b'C', &payload)
}

#[cfg(test)]
pub fn build_sync_frame() -> Vec<u8> {
    build_frontend_frame(b'S', &[])
}

#[cfg(test)]
pub fn build_flush_frame() -> Vec<u8> {
    build_frontend_frame(b'H', &[])
}

pub fn build_frontend_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 4) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn backend_error_sqlstate(payload: &[u8]) -> &'static str {
    let mut index = 0;
    while index < payload.len() {
        let tag = payload[index];
        index += 1;
        if tag == 0 {
            break;
        }
        let Some(relative_end) = payload[index..].iter().position(|byte| *byte == 0) else {
            break;
        };
        let end = index + relative_end;
        if tag == b'C' {
            if let Ok(sqlstate) = std::str::from_utf8(&payload[index..end]) {
                return stable_sqlstate(sqlstate);
            }
        }
        index = end + 1;
    }
    "XX000"
}

fn stable_sqlstate(sqlstate: &str) -> &'static str {
    match sqlstate {
        "00000" => "00000",
        "01000" => "01000",
        "02000" => "02000",
        "03000" => "03000",
        "08000" => "08000",
        "08003" => "08003",
        "08006" => "08006",
        "08P01" => "08P01",
        "0A000" => "0A000",
        "22000" => "22000",
        "22001" => "22001",
        "22003" => "22003",
        "22P02" => "22P02",
        "23502" => "23502",
        "23503" => "23503",
        "23505" => "23505",
        "25006" => "25006",
        "25P02" => "25P02",
        "26000" => "26000",
        "34000" => "34000",
        "3D000" => "3D000",
        "42501" => "42501",
        "42601" => "42601",
        "42703" => "42703",
        "42P01" => "42P01",
        "42P02" => "42P02",
        "XX000" => "XX000",
        _ => "XX000",
    }
}

fn stable_hash(value: &[u8]) -> String {
    // Isolated so this can be upgraded to a deployment-secret HMAC without
    // changing the rest of the Extended Query state machine.
    format!("sha256:{:x}", Sha256::digest(value))
}

fn validate_format_code(code: i16, reason: &'static str) -> Result<(), ExtendedProtocolError> {
    if matches!(code, 0 | 1) {
        Ok(())
    } else {
        Err(ExtendedProtocolError::new(reason))
    }
}

fn parameter_format_for(codes: &[i16], index: usize) -> i16 {
    match codes {
        [] => 0,
        [code] => *code,
        codes => codes[index],
    }
}

fn validate_text_parameter(value: &[u8]) -> Result<(), ExtendedProtocolError> {
    if value.contains(&0) {
        return Err(ExtendedProtocolError::new("invalid_nul_in_text_parameter"));
    }
    strict_utf8_to_string(value)
        .map(|_| ())
        .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))
}

struct Cursor<'a> {
    payload: &'a [u8],
    index: usize,
}

impl<'a> Cursor<'a> {
    fn new(payload: &'a [u8]) -> Self {
        Self { payload, index: 0 }
    }

    fn read_u8(&mut self, reason: &'static str) -> Result<u8, ExtendedProtocolError> {
        let Some(value) = self.payload.get(self.index).copied() else {
            return Err(ExtendedProtocolError::new(reason));
        };
        self.index += 1;
        Ok(value)
    }

    fn read_i16(&mut self, reason: &'static str) -> Result<i16, ExtendedProtocolError> {
        let bytes = self.read_array::<2>(reason)?;
        Ok(i16::from_be_bytes(bytes))
    }

    fn read_u16(&mut self, reason: &'static str) -> Result<u16, ExtendedProtocolError> {
        let bytes = self.read_array::<2>(reason)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_i32(&mut self, reason: &'static str) -> Result<i32, ExtendedProtocolError> {
        let bytes = self.read_array::<4>(reason)?;
        Ok(i32::from_be_bytes(bytes))
    }

    fn read_u32(&mut self, reason: &'static str) -> Result<u32, ExtendedProtocolError> {
        let bytes = self.read_array::<4>(reason)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_array<const N: usize>(
        &mut self,
        reason: &'static str,
    ) -> Result<[u8; N], ExtendedProtocolError> {
        if self.payload.len().saturating_sub(self.index) < N {
            return Err(ExtendedProtocolError::new(reason));
        }
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(&self.payload[self.index..self.index + N]);
        self.index += N;
        Ok(bytes)
    }

    fn read_bytes(
        &mut self,
        len: usize,
        reason: &'static str,
    ) -> Result<&'a [u8], ExtendedProtocolError> {
        if self.payload.len().saturating_sub(self.index) < len {
            return Err(ExtendedProtocolError::new(reason));
        }
        let value = &self.payload[self.index..self.index + len];
        self.index += len;
        Ok(value)
    }

    fn read_cstring(&mut self, reason: &'static str) -> Result<String, ExtendedProtocolError> {
        let Some(relative_end) = self.payload[self.index..]
            .iter()
            .position(|byte| *byte == 0)
        else {
            return Err(ExtendedProtocolError::new(reason));
        };
        let end = self.index + relative_end;
        let value = strict_utf8_to_string(&self.payload[self.index..end])
            .map_err(|_| ExtendedProtocolError::new("PARSE_REJECTED_UNTRUSTED_INPUT"))?;
        self.index = end + 1;
        Ok(value)
    }

    fn finish(&self) -> Result<(), ExtendedProtocolError> {
        if self.index == self.payload.len() {
            Ok(())
        } else {
            Err(ExtendedProtocolError::new(
                "extended_message_trailing_bytes",
            ))
        }
    }
}
