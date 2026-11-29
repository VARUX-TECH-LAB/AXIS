#!/usr/bin/env python3
"""AXIS greeting CLIENT_SSL (0x0800) evidence probe.

Parts:
  greeting  A) raw-socket greeting capture: upstream MySQL direct vs tap
            downstream. Parses capability_flags_1 (lower<<0 | upper<<16),
            checks CLIENT_SSL bit 0x0800, diffs the two byte-exactly.
  pymysql   B) packet-logging MITM (client<->MITM<->tap<->MySQL) +
            PyMySQL PREFERRED (default, no ssl args) and REQUIRED
            (ssl={'verify_mode':'none'}) runs. Logs every MySQL packet with
            direction/seq/len/hex/classification so SSLRequest presence or
            absence is provable at packet level.

All output goes to stdout as plain text evidence lines (EVID: prefix).
"""

import argparse
import socket
import struct
import sys
import threading
import time
import traceback

CLIENT_SSL = 0x0000_0800
CLIENT_LOCAL_FILES = 0x0000_0080
CLIENT_PROTOCOL_41 = 0x0000_0200


def log(msg: str) -> None:
    print(f"EVID {time.strftime('%H:%M:%S')} {msg}", flush=True)


def read_exact(sock: "socket.socket", n: int, timeout: float) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed while reading")
        buf += chunk
    return buf


def read_packet(sock: "socket.socket", timeout: float = 5.0) -> tuple[int, bytes]:
    hdr = read_exact(sock, 4, timeout)
    ln = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    seq = hdr[3]
    payload = read_exact(sock, ln, timeout) if ln else b""
    return seq, payload


def parse_handshake_v10(payload: bytes) -> dict | None:
    """HandshakeV10: 0x0A + version(NUL) + conn_id(4) + auth1(8) + filler(1)
    + caps_lower(2) + charset(1) + status(2) + caps_upper(2) + ..."""
    if not payload or payload[0] != 0x0A:
        return None
    pos = 1
    nul = payload.find(b"\x00", pos)
    if nul < 0:
        return None
    version = payload[pos:nul].decode("ascii", "replace")
    pos = nul + 1
    if len(payload) < pos + 4 + 8 + 1 + 2 + 1 + 2 + 2:
        return None
    conn_id = struct.unpack_from("<I", payload, pos)[0]
    pos += 4 + 8 + 1
    lower = struct.unpack_from("<H", payload, pos)[0]
    pos += 2 + 1 + 2
    upper = struct.unpack_from("<H", payload, pos)[0]
    caps = lower | (upper << 16)
    return {
        "kind": "HandshakeV10",
        "server_version": version,
        "conn_id": conn_id,
        "caps": caps,
        "caps_hex": f"0x{caps:08X}",
        "ssl_bit": bool(caps & CLIENT_SSL),
        "local_files_bit": bool(caps & CLIENT_LOCAL_FILES),
        "protocol_41": bool(caps & CLIENT_PROTOCOL_41),
        "payload_hex": payload.hex(),
        "caps_offset": pos - 4,  # offset of caps_lower inside payload
    }


# ---------------------------------------------------------------- part A


def capture_greeting(port: int, host: str, label: str) -> dict:
    log(f"[{label}] connecting {host}:{port} (raw socket, greeting capture)")
    s = socket.create_connection((host, port), timeout=5)
    seq, payload = read_packet(s, timeout=5.0)
    s.close()
    info = parse_handshake_v10(payload)
    if info is None:
        log(f"[{label}] NOT a HandshakeV10 packet: seq={seq} len={len(payload)} hex={payload[:64].hex()}")
        raise SystemExit(2)
    log(
        f"[{label}] seq={seq} len={len(payload)} server_version={info['server_version']} "
        f"capability_flags_1={info['caps_hex']} CLIENT_SSL(0x0800)={'SET' if info['ssl_bit'] else 'NOT SET'} "
        f"CLIENT_LOCAL_FILES(0x0080)={'SET' if info['local_files_bit'] else 'NOT SET'}"
    )
    log(f"[{label}] greeting payload hex ({len(payload)}B): {info['payload_hex']}")
    log(
        f"[{label}] caps_lower bytes @{info['caps_offset']}-@{info['caps_offset']+1}: "
        f"{payload[info['caps_offset']:info['caps_offset']+2].hex()} | caps_upper "
        f"@{info['caps_offset']+6}-@{info['caps_offset']+7}: {payload[info['caps_offset']+6:info['caps_offset']+8].hex()}"
    )
    return info


def cmd_greeting(args) -> None:
    up_host, up_port = args.up.split(":")[0], int(args.up.split(":")[1])
    tap_host, tap_port = args.tap.split(":")[0], int(args.tap.split(":")[1])
    up = capture_greeting(up_port, up_host, "UPSTREAM-direct-3307")
    down = capture_greeting(tap_port, tap_host, "DOWNSTREAM-via-AXIS-tap")
    same = up["payload_hex"] == down["payload_hex"]
    log(f"A-DIFF upstream.payload == downstream.payload : {same}")
    if not same:
        log(f"A-DIFF upstream.caps={up['caps_hex']} downstream.caps={down['caps_hex']}")
    log(
        f"A-RESULT upstream CLIENT_SSL={'SET' if up['ssl_bit'] else 'NOT SET'} | "
        f"downstream CLIENT_SSL={'SET' if down['ssl_bit'] else 'NOT SET'}"
    )


# ---------------------------------------------------------------- part B (MITM)

TLS_RECORD_TYPES = {0x14: "TLSChangeCipherSpec", 0x15: "TLSAlert", 0x16: "TLSHandshake", 0x17: "TLSAppData"}


class MysqlPacketLogger:
    """Reassembles MySQL packets from a raw byte stream and logs each one.
    After a 32B CLIENT_SSL packet the stream is TLS-opaque: chunks are logged
    with best-effort TLS record classification."""

    def __init__(self, label: str, tls_after_ssl: bool):
        self.label = label
        self.tls_mode = False
        self.expect_tls = tls_after_ssl
        self.buf = b""
        self.n = 0

    def feed(self, data: bytes) -> None:
        self.buf += data
        while True:
            if self.tls_mode:
                if len(self.buf) < 5:
                    return  # wait for more bytes
                t = self.buf[0]
                rl = struct.unpack_from(">H", self.buf, 3)[0]
                total = rl + 5
                if len(self.buf) < total:
                    return  # partial TLS record, wait
                name = TLS_RECORD_TYPES.get(t, f"TLSUnknown(0x{t:02x})")
                self.n += 1
                log(
                    f"{self.label} P#{self.n} TLS-RECORD {name} ver=0x{self.buf[1]:02x}{self.buf[2]:02x} "
                    f"len={total} hex_head={self.buf[: min(48, total)].hex()}"
                )
                self.buf = self.buf[total:]
                continue
            if len(self.buf) < 4:
                if self.buf:
                    log(f"{self.label} header fragment ({len(self.buf)}B): {self.buf.hex()}")
                    self.buf = b""
                return
            ln = self.buf[0] | (self.buf[1] << 8) | (self.buf[2] << 16)
            seq = self.buf[3]
            if len(self.buf) < 4 + ln:
                return  # wait for more
            payload = self.buf[4:4 + ln]
            self.buf = self.buf[4 + ln:]
            self.n += 1
            self.classify(seq, payload)
            if self.expect_tls and len(payload) == 32:
                caps = struct.unpack_from("<I", payload, 0)[0] if len(payload) >= 4 else 0
                if caps & CLIENT_SSL:
                    self.tls_mode = True
                    log(f"{self.label} switching to TLS-opaque mode after SSLRequest")

    def classify(self, seq: int, payload: bytes) -> None:
        if not payload:
            log(f"{self.label} P#{self.n} seq={seq} len=0 (empty)")
            return
        b0 = payload[0]
        if b0 == 0x0A:
            info = parse_handshake_v10(payload)
            if info:
                log(
                    f"{self.label} P#{self.n} seq={seq} len={len(payload)} HandshakeV10 "
                    f"version={info['server_version']} caps={info['caps_hex']} "
                    f"CLIENT_SSL={'SET' if info['ssl_bit'] else 'NOT SET'}"
                )
                return
        if b0 == 0xFF and len(payload) >= 3:
            code = struct.unpack_from("<H", payload, 1)[0]
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} ERR code={code} hex={payload.hex()}")
            return
        if b0 == 0x00 and seq >= 2:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} OK")
            return
        if b0 == 0xFE and 0 < len(payload) < 9:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} EOF")
            return
        if b0 == 0xFE and len(payload) >= 9:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} AuthSwitchRequest hex_head={payload[:48].hex()}")
            return
        if b0 == 0x01 and seq >= 2:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} AuthMoreData hex_head={payload[:48].hex()}")
            return
        if len(payload) >= 4:
            caps = struct.unpack_from("<I", payload, 0)[0]
            if len(payload) == 32:
                kind = (
                    "SSLRequest(32B, CLIENT_SSL SET)"
                    if caps & CLIENT_SSL
                    else "32B handshake-like (CLIENT_SSL not set)"
                )
                log(f"{self.label} P#{self.n} seq={seq} len=32 {kind} caps=0x{caps:08X} hex={payload.hex()}")
                return
            if len(payload) > 32 and (caps & CLIENT_PROTOCOL_41):
                kind = "HandshakeResponse41"
                if caps & CLIENT_SSL:
                    kind += " (CLIENT_SSL SET in HSR)"
                log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} {kind} caps=0x{caps:08X} hex_head={payload[:64].hex()}")
                return
        if b0 == 0x03:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} COM_QUERY sql={payload[1:96]!r}")
            return
        if b0 == 0x01:
            log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} COM_QUIT")
            return
        log(f"{self.label} P#{self.n} seq={seq} len={len(payload)} Other b0=0x{b0:02x} hex_head={payload[:48].hex()}")


def pump(src: socket.socket, dst: socket.socket, label: str, logger: MysqlPacketLogger) -> None:
    try:
        while True:
            data = src.recv(65535)
            if not data:
                log(f"{label} closed")
                break
            logger.feed(data)
            dst.sendall(data)
    except OSError:
        log(f"{label} io-end")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def serve_mitm(mitm_port: int, tap_host: str, tap_port: int, ready: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", mitm_port))
    srv.listen(8)
    ready.set()
    log(f"MITM listening on 127.0.0.1:{mitm_port} -> tap {tap_host}:{tap_port}")
    while True:
        c, addr = srv.accept()
        try:
            u = socket.create_connection((tap_host, tap_port), timeout=5)
        except OSError as e:
            log(f"MITM upstream connect failed: {e}")
            c.close()
            continue
        log(f"MITM accepted {addr}, bridging to tap")
        c2s = MysqlPacketLogger("C2S", tls_after_ssl=True)
        s2c = MysqlPacketLogger("S2C", tls_after_ssl=False)
        threading.Thread(target=pump, args=(c, u, "C2S-sock", c2s), daemon=True).start()
        threading.Thread(target=pump, args=(u, c, "S2C-sock", s2c), daemon=True).start()


def run_pymysql(mode: str, port: int, user: str, password: str, db: str) -> None:
    import pymysql

    log(f"PYMYSQL {mode}: connecting via 127.0.0.1:{port}")
    t0 = time.time()
    try:
        kwargs = dict(
            host="127.0.0.1",
            port=port,
            user=user,
            password=password,
            database=db,
            connect_timeout=6,
            read_timeout=6,
            write_timeout=6,
        )
        if mode == "REQUIRED":
            kwargs["ssl"] = {"verify_mode": "none"}  # REQUIRED + no server-cert verification
        conn = pymysql.connect(**kwargs)
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            row = cur.fetchone()
        log(f"PYMYSQL {mode}: CONNECTED+SELECT1 OK result={row} elapsed={time.time() - t0:.2f}s secure={conn._secure}")
        conn.close()
    except Exception as e:  # noqa: BLE001 - evidence probe: log every failure shape
        log(f"PYMYSQL {mode}: FAILED after {time.time() - t0:.2f}s {type(e).__module__}.{type(e).__name__}: {e}")
        if mode == "REQUIRED":
            import pymysql.err as perr
            import pymysql.constants.CR as CR

            if isinstance(e, perr.OperationalError):
                log(f"PYMYSQL REQUIRED: error.args[0]={e.args[0]!r} CR_SSL_CONNECTION_ERROR={CR.CR_SSL_CONNECTION_ERROR}")


def cmd_pymysql(args) -> None:
    tap_host, tap_port = args.tap.split(":")[0], int(args.tap.split(":")[1])
    ready = threading.Event()
    threading.Thread(
        target=serve_mitm, args=(args.mitm_port, tap_host, tap_port, ready), daemon=True
    ).start()
    ready.wait(5)

    log("=== RUN 1: PyMySQL PREFERRED (default, no ssl args) ===")
    run_pymysql("PREFERRED", args.mitm_port, args.user, args.password, args.db)
    time.sleep(1.0)

    log("=== RUN 2: PyMySQL REQUIRED (ssl={'verify_mode':'none'}) ===")
    run_pymysql("REQUIRED", args.mitm_port, args.user, args.password, args.db)
    time.sleep(1.0)

    log("=== RUN 3 (control): PyMySQL PREFERRED direct to upstream MySQL (no tap) ===")
    up_host, up_port = args.up.split(":")[0], int(args.up.split(":")[1])
    run_pymysql("PREFERRED-direct", up_port, args.user, args.password, args.db)
    time.sleep(0.5)
    log("=== DONE ===")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["greeting", "pymysql"])
    ap.add_argument("--tap", default="127.0.0.1:3308")
    ap.add_argument("--up", default="127.0.0.1:3307")
    ap.add_argument("--mitm-port", dest="mitm_port", type=int, default=3309)
    ap.add_argument("--user", default="testuser")
    ap.add_argument("--password", default="testpass")
    ap.add_argument("--db", default="testdb")
    args = ap.parse_args()
    try:
        if args.mode == "greeting":
            cmd_greeting(args)
        else:
            cmd_pymysql(args)
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        sys.exit(2)


if __name__ == "__main__":
    main()
