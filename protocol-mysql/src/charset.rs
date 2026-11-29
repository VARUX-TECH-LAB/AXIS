//! Charset-aware SQL decoding (Part 04 §21)
//! Must not assume UTF-8.

pub fn decode_sql_bytes(bytes: &[u8], charset_id: u8) -> Result<String, String> {
    match charset_id {
        8 => Ok(decode_latin1(bytes)),
        33 | 45 | 255 => {
            // utf8 variants
            String::from_utf8(bytes.to_vec()).map_err(|e| format!("utf8 decode error: {}", e))
        }
        _ => {
            // fallback: try utf8, else latin1
            match String::from_utf8(bytes.to_vec()) {
                Ok(s) => Ok(s),
                Err(_) => Ok(decode_latin1(bytes)),
            }
        }
    }
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_utf8() {
        let s = "SELECT 'café'";
        let bytes = s.as_bytes();
        let decoded = decode_sql_bytes(bytes, 45).unwrap();
        assert_eq!(decoded, s);
    }

    #[test]
    fn decode_latin1() {
        // latin1 byte 0xE9 is é
        let bytes = [0x53, 0x45, 0x4C, 0x45, 0x43, 0x54, 0x20, 0x27, 0xE9, 0x27];
        let decoded = decode_sql_bytes(&bytes, 8).unwrap();
        assert_eq!(decoded, "SELECT 'é'");
    }

    #[test]
    fn decode_latin1_vs_utf8_mismatch() {
        // Same bytes 0xE9 in utf8 would be invalid (needs 2 bytes for é: 0xC3 0xA9)
        let bytes = [0xE9];
        assert!(decode_sql_bytes(&bytes, 45).is_err());
        assert!(decode_sql_bytes(&bytes, 8).is_ok());
    }
}
