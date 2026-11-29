//! Binary parameter decoder for COM_STMT_EXECUTE
//! MySQL binary protocol: https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_execute.html

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::prepared_registry::MySqlColumnType;

#[derive(Debug, Error)]
pub enum BinaryParamError {
    #[error("payload too short")]
    Truncated,
    #[error("invalid null bitmap")]
    InvalidBitmap,
    #[error("unknown column type {0}")]
    UnknownType(u8),
    #[error("invalid length encoding")]
    InvalidLength,
}

#[derive(Debug, Clone)]
pub struct DecodedParam {
    pub index: usize,
    pub param_type: MySqlColumnType,
    pub is_unsigned: bool,
    pub is_null: bool,
    /// SHA-256 hex of raw bytes (empty for NULL)
    pub hash_hex: String,
    /// Raw bytes length (0 for NULL)
    pub raw_len: usize,
}

#[derive(Debug, Clone)]
pub struct ExecuteParams {
    pub statement_id: u32,
    pub flags: u8,
    pub iteration_count: u32,
    pub params: Vec<DecodedParam>,
}

/// Decode COM_STMT_EXECUTE payload (including 0x17 command byte if present, or without)
/// Returns ExecuteParams with hashes, never raw values stored beyond hashing.
/// `param_count` is from registry (needed to know null bitmap size)
pub fn decode_execute_params(
    payload: &[u8],
    param_count: u16,
) -> Result<ExecuteParams, BinaryParamError> {
    let mut pos = 0;
    // If payload starts with 0x17, skip it
    let has_cmd = payload.first() == Some(&0x17);
    if has_cmd {
        if payload.is_empty() {
            return Err(BinaryParamError::Truncated);
        }
        pos = 1;
    }
    // Need at least 4+1+4 =9 bytes after cmd
    if payload.len() < pos + 9 {
        return Err(BinaryParamError::Truncated);
    }
    let statement_id = u32::from_le_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    pos += 4;
    let flags = payload[pos];
    pos += 1;
    let iteration_count = u32::from_le_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    pos += 4;

    if param_count == 0 {
        // No params
        return Ok(ExecuteParams {
            statement_id,
            flags,
            iteration_count,
            params: Vec::new(),
        });
    }

    let bitmap_len = (param_count as usize).div_ceil(8);
    if payload.len() < pos + bitmap_len + 1 {
        return Err(BinaryParamError::Truncated);
    }
    let null_bitmap = &payload[pos..pos + bitmap_len];
    pos += bitmap_len;
    let new_params_bind_flag = payload[pos];
    pos += 1;

    let mut param_types = Vec::with_capacity(param_count as usize);
    let mut is_unsigned_flags = Vec::with_capacity(param_count as usize);
    if new_params_bind_flag == 1 {
        if payload.len() < pos + (param_count as usize * 2) {
            return Err(BinaryParamError::Truncated);
        }
        for _ in 0..param_count {
            let type_byte = payload[pos];
            let is_unsigned = (payload[pos + 1] & 0x80) != 0;
            let col_type = MySqlColumnType::from_u8(type_byte)
                .ok_or(BinaryParamError::UnknownType(type_byte))?;
            param_types.push(col_type);
            is_unsigned_flags.push(is_unsigned);
            pos += 2;
        }
    } else {
        // If flag 0, types were sent in previous execute and should be reused - for Phase C we require flag 1
        // For simplicity, return error if flag 0 and param_count>0 without prior types
        return Err(BinaryParamError::InvalidLength);
    }

    let mut params = Vec::with_capacity(param_count as usize);
    for i in 0..param_count as usize {
        let is_null = (null_bitmap[i / 8] >> (i % 8)) & 1 == 1;
        if is_null {
            params.push(DecodedParam {
                index: i,
                param_type: param_types[i],
                is_unsigned: is_unsigned_flags[i],
                is_null: true,
                hash_hex: String::new(),
                raw_len: 0,
            });
            continue;
        }
        // Not null: decode based on type
        let col_type = param_types[i];
        let (raw, consumed) = decode_value_for_type(&payload[pos..], col_type)?;
        let hash_hex = hex_sha256(&raw);
        params.push(DecodedParam {
            index: i,
            param_type: col_type,
            is_unsigned: is_unsigned_flags[i],
            is_null: false,
            hash_hex,
            raw_len: raw.len(),
        });
        pos += consumed;
        if pos > payload.len() {
            return Err(BinaryParamError::Truncated);
        }
    }

    Ok(ExecuteParams {
        statement_id,
        flags,
        iteration_count,
        params,
    })
}

fn decode_value_for_type(
    data: &[u8],
    col_type: MySqlColumnType,
) -> Result<(Vec<u8>, usize), BinaryParamError> {
    match col_type {
        MySqlColumnType::Tiny => {
            if data.is_empty() {
                return Err(BinaryParamError::Truncated);
            }
            Ok((vec![data[0]], 1))
        }
        MySqlColumnType::Short | MySqlColumnType::Year => {
            if data.len() < 2 {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[0..2].to_vec(), 2))
        }
        MySqlColumnType::Long | MySqlColumnType::Int24 | MySqlColumnType::Float => {
            if data.len() < 4 {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[0..4].to_vec(), 4))
        }
        MySqlColumnType::LongLong | MySqlColumnType::Double => {
            if data.len() < 8 {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[0..8].to_vec(), 8))
        }
        MySqlColumnType::Date
        | MySqlColumnType::Time
        | MySqlColumnType::DateTime
        | MySqlColumnType::Timestamp => {
            // These are encoded as length + data
            if data.is_empty() {
                return Err(BinaryParamError::Truncated);
            }
            let len = data[0] as usize;
            if data.len() < 1 + len {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[0..1 + len].to_vec(), 1 + len))
        }
        // For string types: length-encoded string
        MySqlColumnType::VarString
        | MySqlColumnType::VarString2
        | MySqlColumnType::String
        | MySqlColumnType::TinyBlob
        | MySqlColumnType::MediumBlob
        | MySqlColumnType::LongBlob
        | MySqlColumnType::Blob
        | MySqlColumnType::Decimal
        | MySqlColumnType::NewDecimal
        | MySqlColumnType::Enum
        | MySqlColumnType::Set
        | MySqlColumnType::Bit
        | MySqlColumnType::Geometry
        | MySqlColumnType::Json => {
            let (len, len_bytes) = decode_lenenc(data)?;
            if data.len() < len_bytes + len {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[len_bytes..len_bytes + len].to_vec(), len_bytes + len))
        }
        MySqlColumnType::Null => Ok((Vec::new(), 0)),
        _ => {
            // For other types, try lenenc
            let (len, len_bytes) = decode_lenenc(data)?;
            if data.len() < len_bytes + len {
                return Err(BinaryParamError::Truncated);
            }
            Ok((data[len_bytes..len_bytes + len].to_vec(), len_bytes + len))
        }
    }
}

fn decode_lenenc(data: &[u8]) -> Result<(usize, usize), BinaryParamError> {
    if data.is_empty() {
        return Err(BinaryParamError::Truncated);
    }
    match data[0] {
        0xFB => Ok((0, 1)), // NULL - but we already handled null bitmap, shouldn't appear
        0xFC => {
            if data.len() < 3 {
                return Err(BinaryParamError::Truncated);
            }
            let len = (data[1] as usize) | ((data[2] as usize) << 8);
            Ok((len, 3))
        }
        0xFD => {
            if data.len() < 4 {
                return Err(BinaryParamError::Truncated);
            }
            let len = (data[1] as usize) | ((data[2] as usize) << 8) | ((data[3] as usize) << 16);
            Ok((len, 4))
        }
        0xFE => {
            if data.len() < 9 {
                return Err(BinaryParamError::Truncated);
            }
            let len = (data[1] as usize)
                | ((data[2] as usize) << 8)
                | ((data[3] as usize) << 16)
                | ((data[4] as usize) << 24)
                | ((data[5] as usize) << 32)
                | ((data[6] as usize) << 40)
                | ((data[7] as usize) << 48)
                | ((data[8] as usize) << 56);
            Ok((len, 9))
        }
        b if b < 0xFB => Ok((b as usize, 1)),
        _ => Err(BinaryParamError::InvalidLength),
    }
}

pub fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_tiny() {
        // statement_id 1, flags 0, iteration 1, param_count 1, null_bitmap 0, new_flag 1, type TINY, value 42
        let mut payload = vec![0x17];
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0); // flags
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x00); // null bitmap for 1 param (bit 0 =0 not null)
        payload.push(1); // new_params
        payload.push(MySqlColumnType::Tiny as u8);
        payload.push(0); // unsigned flag
        payload.push(42); // value
        let res = decode_execute_params(&payload, 1).unwrap();
        assert_eq!(res.params.len(), 1);
        assert_eq!(res.params[0].param_type, MySqlColumnType::Tiny);
        assert!(!res.params[0].is_null);
        assert_eq!(res.params[0].raw_len, 1);
        // hash of [42] should be known
        let expected = hex_sha256(&[42]);
        assert_eq!(res.params[0].hash_hex, expected);
    }

    #[test]
    fn decode_long() {
        let mut payload = vec![0x17];
        payload.extend_from_slice(&2u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x00);
        payload.push(1);
        payload.push(MySqlColumnType::Long as u8);
        payload.push(0);
        payload.extend_from_slice(&12345i32.to_le_bytes());
        let res = decode_execute_params(&payload, 1).unwrap();
        assert_eq!(res.params[0].param_type, MySqlColumnType::Long);
        assert_eq!(res.params[0].raw_len, 4);
    }

    #[test]
    fn decode_null_bitmap() {
        let mut payload = vec![0x17];
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        // 2 params, bitmap 0b00000001 => first null, second not null
        payload.push(0x01);
        payload.push(1);
        payload.push(MySqlColumnType::Long as u8);
        payload.push(0);
        payload.push(MySqlColumnType::Long as u8);
        payload.push(0);
        // only second param value
        payload.extend_from_slice(&99i32.to_le_bytes());
        let res = decode_execute_params(&payload, 2).unwrap();
        assert!(res.params[0].is_null);
        assert!(!res.params[1].is_null);
        assert_eq!(res.params[1].raw_len, 4);
    }

    #[test]
    fn decode_string_blob() {
        let mut payload = vec![0x17];
        payload.extend_from_slice(&4u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x00);
        payload.push(1);
        payload.push(MySqlColumnType::VarString as u8);
        payload.push(0);
        // value "hello" lenenc 5 + bytes
        payload.push(5);
        payload.extend_from_slice(b"hello");
        let res = decode_execute_params(&payload, 1).unwrap();
        assert_eq!(res.params[0].hash_hex, hex_sha256(b"hello"));
    }

    #[test]
    fn hash_known() {
        // known SHA256 of "hello" is 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        assert_eq!(
            hex_sha256(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            hex_sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn decode_date() {
        // DATE with len 4: 2 bytes year, 1 month, 1 day
        let mut payload = vec![0x17];
        payload.extend_from_slice(&5u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x00);
        payload.push(1);
        payload.push(MySqlColumnType::Date as u8);
        payload.push(0);
        payload.push(4); // len
        payload.extend_from_slice(&[0xE7, 0x07, 0x0C, 0x1F]); // 2023-12-31?
        let res = decode_execute_params(&payload, 1).unwrap();
        assert_eq!(res.params[0].param_type, MySqlColumnType::Date);
    }
}
