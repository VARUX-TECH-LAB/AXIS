use std::io;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::pgwire::state::PgSessionState;

#[derive(Debug, Clone)]
pub struct PgErrorResponse {
    pub severity: &'static str,
    pub sqlstate: &'static str,
    pub message: String,
    pub detail: String,
    pub hint: String,
}

impl PgErrorResponse {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        push_field(&mut payload, b'S', self.severity);
        push_field(&mut payload, b'V', self.severity);
        push_field(&mut payload, b'C', self.sqlstate);
        push_field(&mut payload, b'M', &self.message);
        push_field(&mut payload, b'D', &self.detail);
        push_field(&mut payload, b'H', &self.hint);
        payload.push(0);

        let len = (payload.len() + 4) as i32;
        let mut frame = Vec::with_capacity(1 + len as usize);
        frame.push(b'E');
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }
}

pub async fn write_error<W>(writer: &mut W, error: &PgErrorResponse) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&error.to_bytes()).await
}

pub async fn write_error_and_ready<W>(
    writer: &mut W,
    error: &PgErrorResponse,
    state: PgSessionState,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_error(writer, error).await?;
    if let Some(status) = state.ready_for_query_byte() {
        writer.write_all(&ready_for_query(status)).await?;
    }
    writer.flush().await
}

pub fn ready_for_query(status: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6);
    frame.push(b'Z');
    frame.extend_from_slice(&5i32.to_be_bytes());
    frame.push(status);
    frame
}

fn push_field(payload: &mut Vec<u8>, tag: u8, value: &str) {
    payload.push(tag);
    payload.extend_from_slice(value.as_bytes());
    payload.push(0);
}

#[cfg(test)]
pub fn parse_error_response_fields(bytes: &[u8]) -> std::collections::HashMap<u8, String> {
    let mut fields = std::collections::HashMap::new();
    if bytes.first() != Some(&b'E') || bytes.len() < 6 {
        return fields;
    }
    let mut index = 5;
    while index < bytes.len() {
        let tag = bytes[index];
        index += 1;
        if tag == 0 {
            break;
        }
        let Some(relative_end) = bytes[index..].iter().position(|byte| *byte == 0) else {
            break;
        };
        let end = index + relative_end;
        if let Ok(value) = std::str::from_utf8(&bytes[index..end]) {
            fields.insert(tag, value.to_string());
        }
        index = end + 1;
    }
    fields
}
