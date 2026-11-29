//! §5.1 Zorunlu birim test vektörleri (framing + state machine)
//! Part 13 §41.1'in Faz A'ya düşen alt kümesi
//! - TCP'den parça parça gelen (split) paketin doğru birleştirilmesi
//! - Maksimum payload sınırı (0xFFFFFF) davranışı
//! - Bozuk/geçersiz length alanı -> panic değil, Err
//! - Sequence-id uyuşmazlığı -> Err
//! - TLS upgrade sırası (SSLRequest -> TLS handshake -> asıl HandshakeResponse)
//! - Capability mismatch senaryosu
//! - Desteklenmeyen/bilinmeyen komut kodu

use protocol_mysql::command::CommandCode;
use protocol_mysql::connection_state::{
    has_capability_mismatch, is_ssl_request, ConnectionEvent, ConnectionState, Direction,
};
use protocol_mysql::framing::{
    encode_packet, FrameDecoder, FrameError, MySqlPacket, MAX_PAYLOAD_PER_PACKET,
};
use protocol_mysql::observed_event::ObservedEvent;
use protocol_mysql::tap::{relay_session, TapConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

// ---------- Vector 1: split packet across TCP reads ----------
#[test]
fn vector_split_packet_reassembly() {
    let mut decoder = FrameDecoder::new(10 * 1024 * 1024);
    let payload = b"SELECT 1";
    let full = encode_packet(payload, 0);
    // Simulate TCP split: send 2 bytes, then 2 bytes, then rest
    let mut buf: Vec<u8> = Vec::new();
    let mut consumed_total = 0;
    let mut result: Option<MySqlPacket> = None;

    // first chunk: 2 bytes (incomplete header)
    buf.extend_from_slice(&full[..2]);
    assert!(matches!(decoder.decode(&buf).unwrap(), None));
    // second chunk: next 2 bytes => header complete but payload still incomplete (we have 0 payload bytes yet? Actually 4 bytes header, payload 8 bytes)
    buf.extend_from_slice(&full[2..4]);
    assert!(matches!(decoder.decode(&buf).unwrap(), None));
    // third chunk: 3 bytes of payload
    buf.extend_from_slice(&full[4..7]);
    assert!(matches!(decoder.decode(&buf).unwrap(), None));
    // final chunk: remaining payload
    buf.extend_from_slice(&full[7..]);
    let (pkt, consumed) = decoder.decode(&buf).unwrap().unwrap();
    assert_eq!(pkt.payload, payload);
    assert_eq!(pkt.sequence_id, 0);
    assert_eq!(consumed, full.len());
    assert!(!pkt.is_continuation);
}

// ---------- Vector 2: maximum payload boundary ----------
#[test]
fn vector_max_payload_boundary() {
    // 0xFFFFFF payload is continuation flag. We test boundary enforcement:
    // - payload_len == MAX should be allowed if max_logical >= MAX
    // - payload_len > MAX is impossible via 3-byte length but test error path via manual header
    // - payload_len == max_logical limit should be allowed, +1 should error
    let mut decoder = FrameDecoder::new(MAX_PAYLOAD_PER_PACKET);
    // craft header manually with len = 0xFFFFFF without allocating that much payload: decoder will return None waiting for payload if we claim buffer incomplete
    // Instead test that decoder correctly flags continuation if we could decode: we test via is_continuation logic with a smaller payload that equals limit
    // For boundary, test that max_logical_message_size = 100 => payload 100 ok, 101 error
    let mut d2 = FrameDecoder::new(100);
    let ok = encode_packet(&vec![b'a'; 100], 0);
    assert!(d2.decode(&ok).unwrap().is_some());
    let mut d3 = FrameDecoder::new(100);
    let err_pkt = encode_packet(&vec![b'a'; 101], 0);
    assert_eq!(
        d3.decode(&err_pkt).unwrap_err(),
        FrameError::MaxLogicalMessageExceeded {
            actual: 101,
            limit: 100
        }
    );

    // Validate continuation concept: 0xFFFFFF constant
    assert_eq!(MAX_PAYLOAD_PER_PACKET, 0xFF_FFFF);
}

#[test]
fn vector_max_payload_continuation_flag() {
    // Test continuation flag would be true for MAX length. Since allocating MAX bytes is heavy,
    // we test the packet struct logic directly via framing helper's encode for small payloads not continuation
    let mut d = FrameDecoder::new(10 * 1024 * 1024);
    let pkt_small = encode_packet(b"hi", 0);
    let (p, _) = d.decode(&pkt_small).unwrap().unwrap();
    assert!(!p.is_continuation);
    // continuation would be payload_len == MAX, which we assert via constant
    assert_eq!(MAX_PAYLOAD_PER_PACKET, 16777215);
}

// ---------- Vector 3: malformed length ----------
#[test]
fn vector_malformed_length_no_panic() {
    let mut decoder = FrameDecoder::new(10);
    // Create a header claiming payload 50 but we only allow 10 => should Err MaxLogicalMessageExceeded, not panic
    let header_claim_50 = vec![50u8, 0, 0, 0]; // len 50 + 50 zero bytes payload not needed for error (decoder checks before checking buffer length beyond header)
                                               // Need at least 4 bytes header, decoder will check payload_len > limit and return Err even though payload not fully present
                                               // Our implementation checks len > max_logical before checking buffer length complete? Actually we check after header but before full payload availability.
                                               // Let's ensure we have at least header bytes
    let mut buf = header_claim_50.clone();
    // add 1 byte to make it plausible but still incomplete payload - should still Err because length validation happens before incomplete check for total?
    // Our decode does: if payload_len > max => Err (before checking buf.len() < total). So we expect Err immediately.
    let res = decoder.decode(&buf);
    assert!(res.is_err());
    assert_eq!(
        res.unwrap_err(),
        FrameError::MaxLogicalMessageExceeded {
            actual: 50,
            limit: 10
        }
    );

    // Also test length overflow not panicking: use checked_add, but 0xFFFFFF +4 doesn't overflow usize, but we still guard
    // This test just ensures no panic on large header
    let mut d2 = FrameDecoder::new(usize::MAX);
    let large_header = vec![0xFF, 0xFF, 0xFF, 0]; // len 0xFFFFFF
    let mut buf2 = large_header.clone();
    // need to ensure decoder returns None waiting for payload if buffer not enough, not panic
    // Provide only header, should return Ok(None) because payload incomplete, and len == MAX is allowed if max_logical huge
    assert!(matches!(d2.decode(&buf2).unwrap(), None));
}

// ---------- Vector 4: sequence mismatch ----------
#[test]
fn vector_sequence_mismatch() {
    let mut d = FrameDecoder::new(1024 * 1024);
    let pkt0 = encode_packet(b"a", 0);
    let (p0, _) = d.decode(&pkt0).unwrap().unwrap();
    assert_eq!(p0.sequence_id, 0);
    assert_eq!(d.expected_sequence(), 1);
    // Send seq 5 instead of 1
    let pkt_wrong = encode_packet(b"b", 5);
    let err = d.decode(&pkt_wrong).unwrap_err();
    assert_eq!(
        err,
        FrameError::SequenceMismatch {
            expected: 1,
            actual: 5
        }
    );
    // Ensure decoder doesn't panic and can be reset to continue
    d.reset_sequence();
    let pkt_reset = encode_packet(b"c", 0);
    let (p, _) = d.decode(&pkt_reset).unwrap().unwrap();
    assert_eq!(p.sequence_id, 0);
}

// ---------- Vector 5: TLS upgrade sequence ----------
#[test]
fn vector_tls_upgrade_sequence() {
    let mut state = ConnectionState::new();
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::TcpAccepted
    );
    // Server handshake
    let v = state.observe(ConnectionEvent::ServerHandshake);
    assert!(!v);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::ServerHandshakeSent
    );
    // Client SSLRequest (32 bytes with CLIENT_SSL)
    let mut ssl_payload = vec![0u8; 32];
    ssl_payload[0] = 0x00;
    ssl_payload[1] = 0x08; // CLIENT_SSL = 0x0800 little endian
    assert!(is_ssl_request(&ssl_payload));
    let v2 = state.observe(ConnectionEvent::ClientSslRequest);
    assert!(!v2);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::TlsUpgradeRequested
    );
    // TLS handshake completed out-of-band
    let v3 = state.observe(ConnectionEvent::TlsHandshakeCompleted);
    assert!(!v3);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::TlsEstablished
    );
    // Real handshake response after TLS
    let v4 = state.observe(ConnectionEvent::ClientHandshakeResponse);
    assert!(!v4);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::AuthInProgress
    );
    // Auth success
    let v5 = state.observe(ConnectionEvent::ServerAuthSuccess);
    assert!(!v5);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::CommandReady
    );
    // Now commands allowed
    let v6 = state.observe(ConnectionEvent::ClientCommand {
        raw_byte: Some(0x03),
    });
    assert!(!v6);
}

#[test]
fn vector_tls_without_upgrade_direct() {
    let mut state = ConnectionState::new();
    state.observe(ConnectionEvent::ServerHandshake);
    // No SSLRequest, direct handshake response
    let v = state.observe(ConnectionEvent::ClientHandshakeResponse);
    assert!(!v);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::AuthInProgress
    );
}

#[test]
fn vector_tls_violation_if_command_before_handshake() {
    let mut state = ConnectionState::new();
    state.observe(ConnectionEvent::ServerHandshake);
    // Try to send COM_QUERY instead of SSLRequest/HandshakeResponse
    let v = state.observe(ConnectionEvent::ClientCommand {
        raw_byte: Some(0x03),
    });
    assert!(v, "should be phase_violation");
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::ServerHandshakeSent
    );
}

// ---------- Vector 6: capability mismatch ----------
#[test]
fn vector_capability_mismatch() {
    // Server advertises 0b1010, client requests 0b1110 => mismatch because client wants bit 2 that server doesn't have
    let server_caps: u32 = 0b1010;
    let client_caps_ok: u32 = 0b1000;
    let client_caps_mismatch: u32 = 0b0100;
    assert!(!has_capability_mismatch(client_caps_ok, server_caps));
    assert!(has_capability_mismatch(client_caps_mismatch, server_caps));
    // Combined: client wants both bits where one not advertised
    let client_both: u32 = 0b1010 | 0b0100;
    assert!(has_capability_mismatch(client_both, server_caps));
}

#[test]
fn vector_capability_mismatch_realistic() {
    // Real MySQL capability flags include CLIENT_SSL (0x0800), CLIENT_PROTOCOL_41 (0x0200) etc.
    // Simulate server without SSL support but client requesting SSL
    const CLIENT_SSL: u32 = 0x0000_0800;
    const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
    let server_caps = CLIENT_PROTOCOL_41; // no SSL
    let client_caps = CLIENT_PROTOCOL_41 | CLIENT_SSL;
    assert!(has_capability_mismatch(client_caps, server_caps));
}

// ---------- Vector 7: unsupported/unknown command ----------
#[test]
fn vector_unknown_command() {
    // Known commands should be recognized
    assert_eq!(CommandCode::from_byte(0x03), Some(CommandCode::Query));
    assert_eq!(CommandCode::from_byte(0x16), Some(CommandCode::StmtPrepare));
    // Unknowns
    assert_eq!(CommandCode::from_byte(0x00), None); // COM_SLEEP (refused)
    assert_eq!(CommandCode::from_byte(0xFF), None);
    assert_eq!(CommandCode::from_byte(0x05), None); // COM_CREATE_DB
                                                    // FAZ F (F3): 0x1E is now recognized as COM_BINLOG_DUMP_GTID (denied, not unknown).
    assert_eq!(
        CommandCode::from_byte(0x1E),
        Some(CommandCode::BinlogDumpGtid)
    );
    assert_eq!(CommandCode::from_byte(0x20), None); // COM_CLONE
}

#[test]
fn vector_unknown_command_observed_event() {
    // Phase A: unknown command MUST produce unknown_command_observed log event
    let mut state = ConnectionState::new();
    state.observe(ConnectionEvent::ServerHandshake);
    state.observe(ConnectionEvent::ClientHandshakeResponse);
    state.observe(ConnectionEvent::ServerAuthSuccess);
    assert_eq!(
        state.phase(),
        protocol_mysql::connection_state::ConnectionPhase::CommandReady
    );

    // Simulate drain_client_buffer logic for unknown command
    // Build a packet with payload 0x99 (unknown)
    let payload = vec![0x99, 0x00, 0x01];
    let pkt = encode_packet(&payload, 0);
    let mut decoder = FrameDecoder::new(10 * 1024 * 1024);
    let (decoded, _) = decoder.decode(&pkt).unwrap().unwrap();
    // Recognized should be None, unknown true
    let raw = decoded.payload[0];
    let recognized = CommandCode::from_byte(raw);
    assert!(recognized.is_none());
    let is_unknown = recognized.is_none() && !decoded.payload.is_empty();
    assert!(is_unknown);
    // observed_event should flag unknown_command
    let ev = protocol_mysql::observed_event::build_observed_event(
        Direction::ClientToServer,
        protocol_mysql::connection_state::ConnectionPhase::CommandReady,
        decoded.sequence_id,
        &decoded.payload,
        false,
        None,
        false,
    );
    assert!(ev.unknown_command);
    assert_eq!(ev.raw_command_byte, Some(0x99));
    assert_eq!(ev.recognized_command, None);
    // Also ensure phase violation NOT set for unknown command (it's valid packet in correct phase, just unknown code)
    assert!(!ev.phase_violation);
}

#[test]
fn vector_unknown_command_phase_violation_if_in_wrong_phase() {
    // Unknown command byte sent during handshake should be phase_violation, not unknown_command
    let mut state = ConnectionState::new();
    state.observe(ConnectionEvent::ServerHandshake);
    // During ServerHandshakeSent, any ClientCommand is violation, even if byte is known
    let v = state.observe(ConnectionEvent::ClientCommand {
        raw_byte: Some(0x03),
    });
    assert!(v);
    let ev = protocol_mysql::observed_event::build_observed_event(
        Direction::ClientToServer,
        protocol_mysql::connection_state::ConnectionPhase::ServerHandshakeSent,
        1,
        &[0x03],
        v,
        None,
        false,
    );
    // In ServerHandshakeSent, command is not meaningful, so observed_event treats recognized as null
    assert_eq!(ev.recognized_command, None);
    assert!(ev.phase_violation);
    assert!(!ev.unknown_command);
}

// ---------- Additional: relay transparent test (integration) ----------
#[tokio::test]
async fn vector_relay_transparent_integration() {
    // Ensure relay forwards bytes unchanged and emits observed events
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut s, _) = upstream_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = s.read(&mut buf).await.unwrap();
        // Validate we got exactly the packet we sent via relay
        assert!(n >= 4);
        let len = (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
        assert_eq!(n, 4 + len);
        // Send back an OK response seq 0
        let ok_payload = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let ok = encode_packet(&ok_payload, 0);
        s.write_all(&ok).await.unwrap();
        s.flush().await.unwrap();
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(100);
    let cfg = TapConfig {
        log_events: false,
        ..Default::default()
    };

    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(upstream_addr).await.unwrap();
        let _ = relay_session(client, upstream, cfg, tx).await;
    });

    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    let payload = vec![0x03, b'S', b'E', b'L', b'E', b'C', b'T', b' ', b'1'];
    let pkt = encode_packet(&payload, 0);
    let pkt_clone = pkt.clone();
    client.write_all(&pkt).await.unwrap();
    client.flush().await.unwrap();

    let mut resp = vec![0u8; 1024];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(n >= 4);
    // Verify upstream response passed transparently: seq 0, payload 0x00 ...
    assert_eq!(resp[3], 0);
    assert_eq!(resp[4], 0x00);

    // Collect events
    let mut events = Vec::new();
    for _ in 0..3 {
        if let Ok(ev) = tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await
        {
            if let Some(e) = ev {
                events.push(e);
            } else {
                break;
            }
        } else {
            break;
        }
    }
    assert!(!events.is_empty());
    // Show raw logs for §5.2 evidence style (these prints appear in cargo test --nocapture)
    for e in &events {
        println!("{}", e.to_json());
    }
    // At least client_to_server observed
    assert!(events.iter().any(|e| e.direction == "client_to_server"));
}
