use std::collections::HashMap;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::gate::ast_normalizer::strict_utf8_to_string;

pub const POSTGRES_PROTOCOL_3: i32 = 196_608;
pub const SSL_REQUEST_CODE: i32 = 80_877_103;
pub const GSSENC_REQUEST_CODE: i32 = 80_877_104;
pub const CANCEL_REQUEST_CODE: i32 = 80_877_102;
pub const DEFAULT_STARTUP_MAX_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct StartupPacket {
    pub raw: Vec<u8>,
    pub protocol_or_code: i32,
    pub params: StartupParams,
}

#[derive(Debug, Clone, Default)]
pub struct StartupParams {
    pub user: Option<String>,
    pub database: Option<String>,
    pub application_name: Option<String>,
    pub replication: Option<String>,
    pub all: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupKind {
    Startup,
    SslRequest,
    GssEncRequest,
    CancelRequest,
    Unsupported(i32),
}

#[derive(Debug, Clone)]
pub struct FrontendFrame {
    pub tag: u8,
    pub raw: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SimpleQueryMessage {
    pub sql: String,
    pub original_frame: Vec<u8>,
    pub message_len_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMessageKind {
    SimpleQuery,
    Terminate,
    Unsupported(UnsupportedFrontendMessage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedFrontendMessage {
    ExtendedQuery { tag: u8, name: &'static str },
    CopyProtocol { tag: u8, name: &'static str },
    FunctionCall,
    Unknown(u8),
}

impl UnsupportedFrontendMessage {
    pub fn label(&self) -> String {
        match self {
            Self::ExtendedQuery { name, .. } => format!("extended_query_{name}"),
            Self::CopyProtocol { name, .. } => format!("copy_protocol_{name}"),
            Self::FunctionCall => "function_call".to_string(),
            Self::Unknown(tag) => format!("unknown_frontend_message_0x{tag:02x}"),
        }
    }
}

pub async fn read_startup_packet<R>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<Option<StartupPacket>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    if let Err(error) = reader.read_exact(&mut len_buf).await {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(error);
    }
    let len = i32::from_be_bytes(len_buf);
    if len < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL startup packet length",
        ));
    }
    let len_usize = len as usize;
    if len_usize > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PostgreSQL startup packet exceeds AXIS lab limit",
        ));
    }

    let payload_len = len_usize - 4;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    let mut raw = Vec::with_capacity(len_usize);
    raw.extend_from_slice(&len_buf);
    raw.extend_from_slice(&payload);
    let protocol_or_code = i32::from_be_bytes(payload[0..4].try_into().expect("payload len"));
    let params = if protocol_or_code == POSTGRES_PROTOCOL_3 {
        parse_startup_params(&payload[4..])
    } else {
        StartupParams::default()
    };

    Ok(Some(StartupPacket {
        raw,
        protocol_or_code,
        params,
    }))
}

pub fn classify_startup(packet: &StartupPacket) -> StartupKind {
    match packet.protocol_or_code {
        POSTGRES_PROTOCOL_3 => StartupKind::Startup,
        SSL_REQUEST_CODE => StartupKind::SslRequest,
        GSSENC_REQUEST_CODE => StartupKind::GssEncRequest,
        CANCEL_REQUEST_CODE => StartupKind::CancelRequest,
        other => StartupKind::Unsupported(other),
    }
}

pub async fn read_frontend_frame<R>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<Option<FrontendFrame>>
where
    R: AsyncRead + Unpin,
{
    let mut tag = [0u8; 1];
    if let Err(error) = reader.read_exact(&mut tag).await {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(error);
    }
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = i32::from_be_bytes(len_buf);
    if len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL frontend message length",
        ));
    }
    let len_usize = len as usize;
    if len_usize > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PostgreSQL frontend message exceeds AXIS lab limit",
        ));
    }

    let mut payload = vec![0u8; len_usize - 4];
    reader.read_exact(&mut payload).await?;
    let mut raw = Vec::with_capacity(1 + len_usize);
    raw.push(tag[0]);
    raw.extend_from_slice(&len_buf);
    raw.extend_from_slice(&payload);

    Ok(Some(FrontendFrame {
        tag: tag[0],
        raw,
        payload,
    }))
}

pub fn classify_frontend(frame: &FrontendFrame) -> FrontendMessageKind {
    match frame.tag {
        b'Q' => FrontendMessageKind::SimpleQuery,
        b'X' => FrontendMessageKind::Terminate,
        b'P' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "parse",
        }),
        b'B' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "bind",
        }),
        b'D' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "describe",
        }),
        b'E' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "execute",
        }),
        b'S' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "sync",
        }),
        b'H' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "flush",
        }),
        b'C' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::ExtendedQuery {
            tag: frame.tag,
            name: "close",
        }),
        b'F' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::FunctionCall),
        b'd' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::CopyProtocol {
            tag: frame.tag,
            name: "copy_data",
        }),
        b'c' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::CopyProtocol {
            tag: frame.tag,
            name: "copy_done",
        }),
        b'f' => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::CopyProtocol {
            tag: frame.tag,
            name: "copy_fail",
        }),
        other => FrontendMessageKind::Unsupported(UnsupportedFrontendMessage::Unknown(other)),
    }
}

pub fn extract_simple_query(frame: &FrontendFrame) -> io::Result<SimpleQueryMessage> {
    if frame.tag != b'Q' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frontend message is not Simple Query",
        ));
    }
    if frame.payload.is_empty() || frame.payload.last() != Some(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Simple Query payload is not null terminated",
        ));
    }
    let sql_bytes = &frame.payload[..frame.payload.len() - 1];
    if sql_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Simple Query payload contains an interior null byte",
        ));
    }
    let sql = strict_utf8_to_string(sql_bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {}", error.reason_code(), error.safe_label()),
        )
    })?;

    Ok(SimpleQueryMessage {
        sql,
        original_frame: frame.raw.clone(),
        message_len_bytes: frame.raw.len(),
    })
}

pub fn build_simple_query_frame(sql: &str) -> Vec<u8> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    let len = (payload.len() + 4) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(b'Q');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn parse_startup_params(payload: &[u8]) -> StartupParams {
    let mut params = StartupParams::default();
    let mut parts = payload.split(|byte| *byte == 0);
    while let Some(key) = parts.next() {
        if key.is_empty() {
            break;
        }
        let Some(value) = parts.next() else {
            break;
        };
        let Ok(key) = std::str::from_utf8(key) else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(value) else {
            continue;
        };
        let key = key.to_string();
        let value = value.to_string();
        match key.as_str() {
            "user" => params.user = Some(value.clone()),
            "database" => params.database = Some(value.clone()),
            "application_name" => params.application_name = Some(value.clone()),
            "replication" => params.replication = Some(value.clone()),
            _ => {}
        }
        params.all.insert(key, value);
    }
    params
}
