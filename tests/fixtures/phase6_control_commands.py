"""Real MySQL 8.4 auth via PyMySQL; synthetic control frames via private APIs.

The empty command uses a literal zero-length frame. Command measurements are
synchronized with the Rust relay byte counter before any liveness queries.
"""
import json
import struct
import sys

import pymysql
from pymysql.constants import CLIENT

port, scenario = int(sys.argv[1]), sys.argv[2]


def connect(target_port, multi=False):
    return pymysql.connect(host="127.0.0.1", port=target_port, user="testuser",
                           password="testpass", database="testdb", ssl_disabled=True,
                           autocommit=True, read_timeout=10, write_timeout=10,
                           client_flag=CLIENT.MULTI_STATEMENTS if multi else 0)


def emit(value):
    print(json.dumps(value), flush=True)


def checkpoint(command, expected_bytes, action):
    emit({"before": command, "expected_bytes": expected_bytes})
    assert sys.stdin.readline().strip() == "go"
    result = action()
    emit({"after": command, "result": result})
    assert sys.stdin.readline().strip() == "go"


def command(conn, opcode, payload=b"", deny=False):
    conn._execute_command(opcode, payload)
    try:
        result = conn._read_packet()
    except pymysql.MySQLError as error:
        assert deny and error.args[0] == 1142, repr(error)
        return {"err": error.args[0], "reason": error.args[1]}
    assert not deny, "expected AXIS ERR"
    return {"reply_prefix": result.get_all_data()[:1].hex()}


def query_one(conn):
    with conn.cursor() as cursor:
        cursor.execute("SELECT 1")
        assert cursor.fetchone() == (1,)


# Prove that the server option really enables batches even without the
# handshake MULTI_STATEMENTS bit. This direct connection never enters AXIS.
if scenario.startswith("set_option"):
    with connect(3307) as direct:
        assert not direct.client_flag & CLIENT.MULTI_STATEMENTS
        command(direct, 0x1B, b"\0\0")
        with direct.cursor() as cursor:
            cursor.execute("SELECT 1; SELECT 2")
            assert cursor.fetchone() == (1,)
            assert cursor.nextset()
            assert cursor.fetchone() == (2,)
        emit({"direct_server_set_option_enabled_batches": True})

conn = connect(port, multi=scenario == "set_option_multi")
with connect(3307) as victim:
    with victim.cursor() as cursor:
        cursor.execute("SELECT VERSION(), CONNECTION_ID()")
        version, victim_id = cursor.fetchone()
        assert version.startswith("8.4."), version
    emit({"server_version": version, "synthetic_frames": True,
          "handshake_multi_statements": bool(conn.client_flag & CLIENT.MULTI_STATEMENTS),
          "victim_thread_id": victim_id})
    if scenario == "process_kill":
        checkpoint("COM_PROCESS_KILL", 0,
                   lambda: command(conn, 0x0C, struct.pack("<I", victim_id), deny=True))
        query_one(victim)
        emit({"victim_select_1": "alive"})
    elif scenario.startswith("set_option"):
        checkpoint("COM_SET_OPTION_ON", 7, lambda: command(conn, 0x1B, b"\0\0"))
        checkpoint("MULTI_QUERY", 0, lambda: command(conn, 0x03, b"SELECT 1; SELECT 2", deny=True))
    elif scenario == "empty":
        def empty():
            conn._write_bytes(b"\0\0\0\0")
            conn._next_seq_id = 1
            try:
                conn._read_packet()
            except pymysql.MySQLError as error:
                assert error.args[0] == 1142, repr(error)
                return {"err": error.args[0], "reason": error.args[1]}
            raise AssertionError("expected empty-command ERR")
        checkpoint("EMPTY_COMMAND", 0, empty)
    else:
        raise AssertionError(scenario)
    query_one(conn)
    emit({"tap_select_1": "alive"})
conn.close()
