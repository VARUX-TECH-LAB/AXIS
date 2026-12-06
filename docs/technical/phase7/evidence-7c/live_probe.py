"""Real MySQL + signed binary: masking, TTY approval/reveal, salted dictionary probes.
Only synthetic lab credentials. Private signing keys remain outside the repository.
Run with release-work/venv/bin/python after cargo build --locked --bins.
"""
import base64, concurrent.futures, hashlib, hmac, json, os, pathlib, re, shutil, signal, subprocess, tempfile, time
import pymysql
ROOT = pathlib.Path.cwd()
OUT = ROOT / 'docs/technical/phase7/evidence-7c'
BINS = ROOT / 'target/debug'
SECRET = 'phase7c-disposable-lab-identity-secret'

def jwt(audience):
    def enc(value):
        return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).decode().rstrip('=')
    parts = [enc({'alg': 'HS256', 'typ': 'JWT'}), enc({'sub': 'lab.operator', 'aud': audience, 'jti': __import__('uuid').uuid4().hex, 'exp': int(time.time())+60})]
    signature = hmac.new(SECRET.encode(), '.'.join(parts).encode(), hashlib.sha256).digest()
    return '.'.join(parts+[base64.urlsafe_b64encode(signature).decode().rstrip('=')])

def conn(port, multi=True):
    return pymysql.connect(host='127.0.0.1', port=port, user='testuser', password='testpass', database='testdb', ssl_disabled=True, autocommit=True, read_timeout=15, write_timeout=5, client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS if multi else 0)

def query(port, sql, multi=True):
    try:
        with conn(port, multi) as db:
            with db.cursor() as cur:
                cur.execute(sql)
                result = cur.fetchall()
        return {'ok': True, 'rows': result}
    except Exception as error:
        return {'ok': False, 'error': str(error)}

def wait_for(check, seconds=12):
    deadline = time.monotonic()+seconds
    while time.monotonic()<deadline:
        value = check()
        if value: return value
        time.sleep(.03)
    raise RuntimeError('probe deadline exceeded')

def tty(port, process, stderr, sql, reveal=False):
    before = stderr.read_text(errors='replace')
    with concurrent.futures.ThreadPoolExecutor() as pool:
        pending = pool.submit(query, port, sql)
        def audience():
            added = stderr.read_text(errors='replace')[len(before):]
            matches = re.findall(r'Identity proof audience: ([a-f0-9-]+)', added)
            if pending.done() and not matches:
                raise RuntimeError(f'expected approval, got {pending.result()}')
            return matches[-1] if matches else None
        aud = wait_for(audience)
        pre_reveal = stderr.read_text(errors='replace')
        assert 'LEAK_TTY_7C' not in pre_reveal
        assert 'LEAK_REVEAL_7C' not in pre_reveal
        assert 'SQL evidence' in pre_reveal
        print(f'LIVE_TTY masked_default=true raw_marker_before_reveal=0 reveal_requested={reveal}', flush=True)
        if reveal:
            process.stdin.write(f'reveal\nlab.operator\n{jwt(aud)}\n'); process.stdin.flush()
            wait_for(lambda: 'SQL (audited reveal)' in stderr.read_text(errors='replace'))
            wal = stderr.parent/'audit.wal'
            assert any(json.loads(line)['payload'].get('event_type') == 'ApprovalSqlRevealed' for line in wal.read_text().splitlines())
            assert 'LEAK_REVEAL_7C' in stderr.read_text(errors='replace')
            print('LIVE_TTY raw_visible_only_after_signed_reveal=true', flush=True)
        action = 'approve' if reveal else 'reject'
        process.stdin.write(f'{action}\nlab.operator\n{jwt(aud)}\n'); process.stdin.flush()
        result = pending.result(timeout=12)
        assert result['ok'] == reveal, result
        print(f'LIVE_TTY action={action} result={json.dumps(result)}', flush=True)

def prepared(port, sql):
    try:
        with conn(port) as db:
            db._execute_command(22, sql)
            packet = db._read_packet()
            data = packet.get_all_data()
            columns, params = int.from_bytes(data[5:7], 'little'), int.from_bytes(data[7:9], 'little')
            for count in [params, columns]:
                for _ in range(count): db._read_packet()
                if count: db._read_packet()
        return {'ok': True, 'columns': columns, 'params': params}
    except Exception as error: return {'ok': False, 'error': str(error)}

def run(name, port, reveal=False):
    out = OUT/name
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='axis7c-private-') as private:
        keys = pathlib.Path(private)
        subprocess.run([str(BINS/'axis-evidence-keygen'), '--out', str(keys)], check=True, stdout=subprocess.DEVNULL)
        shutil.copy(keys/'axis-evidence-ed25519.public.json', out/'public-key.json')
        env = os.environ.copy()
        env.update(AXIS_MYSQL_INTROSPECTION_USER='axis_meta', AXIS_MYSQL_INTROSPECTION_PASSWORD='axis_meta_pass_2026', AXIS_MYSQL_APPROVAL_TTY='1', AXIS_OPERATOR_IDENTITY_SECRET=SECRET, AXIS_MYSQL_ENGINE_SAFETY='on')
        stderr = out/'tap.stderr'
        with (out/'tap.stdout').open('w') as stdout, stderr.open('w') as err:
            process = subprocess.Popen([str(BINS/'axis-mysql-tap'), f'127.0.0.1:{port}', '127.0.0.1:3307', str(out/'audit.wal'), str(keys/'axis-evidence-ed25519.private.json')], stdin=subprocess.PIPE, stdout=stdout, stderr=err, text=True, env=env)
            try:
                wait_for(lambda: 'MYSQL-SIGNED-TAP listening' in stderr.read_text(errors='replace'))
                pin = query(port, 'SELECT id FROM t7a WHERE id = 4711')
                assert pin['ok'], pin
                print(f'LIVE_PIN {name} {json.dumps(pin)}', flush=True)
                if not reveal:
                    probe = subprocess.run([str(pathlib.Path(__import__('sys').executable)), str(OUT.parent/'evidence-7a/mysql_probe_client.py'), str(port)], capture_output=True, text=True, check=True)
                    (out/'client.txt').write_text(probe.stdout)
                    print(probe.stdout, end='', flush=True)
                    print('LIVE_MULTI_OFF', json.dumps(query(port, 'SELECT 1; DROP TABLE t7a', multi=False)), flush=True)
                    print('LIVE_PREPARE_OK', json.dumps(prepared(port, "SELECT 'LEAK_PREPARE_7C'")), flush=True)
                    print('LIVE_PREPARE_ERR', json.dumps(prepared(port, "SELECT 'LEAK_PREPARE_ERR_7C' FROM table_missing7c")), flush=True)
                    print('LIVE_FILE_IO', json.dumps(query(port, "LOAD DATA LOCAL INFILE '/tmp/LEAK_FILE_7C' INTO TABLE t7a")), flush=True)
                    tty(port, process, stderr, "CREATE TABLE tty7c (secret VARCHAR(50) DEFAULT 'LEAK_TTY_7C', id INT DEFAULT 4711)")
                else:
                    tty(port, process, stderr, "CREATE TABLE reveal7c (secret VARCHAR(50) DEFAULT 'LEAK_REVEAL_7C', id INT DEFAULT 4711)", reveal=True)
            finally:
                process.send_signal(signal.SIGINT)
                try: result = process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(); raise
                (out/'exit.txt').write_text(f'EXIT={result}\n')
                assert result == 0, stderr.read_text(errors='replace')
        verified = subprocess.run([str(BINS/'axis-audit-verify'), '--epochs', str(out/'epochs.log'), str(out/'audit.wal')], capture_output=True, text=True)
        (out/'verify.txt').write_text(verified.stdout+verified.stderr+f'EXIT={verified.returncode}\n')
        assert verified.returncode == 0, verified.stderr
        print(verified.stdout, end='', flush=True)
        rows = [json.loads(line) for line in (out/'audit.wal').read_text().splitlines()]
        starts = [r for r in rows if r['event_type'] == 'run_started']
        assert len(starts) == 1, [r['event_type'] for r in rows[:3]]
        salt = bytes.fromhex(starts[0]['payload']['mysql_digest_salt'])
        assert sum('mysql_digest_salt' in r['payload'] for r in rows) == 1
        pin_sql = 'SELECT id FROM t7a WHERE id = 4711'
        def frame(sql):
            body = b'\x03'+sql.encode()
            return len(body).to_bytes(3, 'little')+b'\x00'+body
        target = hashlib.sha256(salt+frame(pin_sql)).hexdigest()
        assert any(r['payload'].get('wire_hash') == target for r in rows)
        markers = ['LEAK_INSERT_7A','LEAK_HASHCOMMENT_7A','LEAK_DQ_7A','LEAK_MULTI_7A','LEAK_BLOCK_7C','LEAK_PREPARE_7C','LEAK_PREPARE_ERR_7C','LEAK_FILE_7C','LEAK_TTY_7C','LEAK_REVEAL_7C']
        for file in ['audit.wal','epochs.log','tap.stdout']+([] if reveal else ['tap.stderr']):
            data = (out/file).read_text()
            assert not any(marker.lower() in data.lower() for marker in markers), file
            print(f'LIVE_NO_RAW {name}/{file} marker_count=0', flush=True)
        # For explicit reveal, the terminal shares stderr with tracing. Strip only
        # the authorized terminal JSON block before checking tracing lines.
        if reveal:
            data = stderr.read_text()
            sanitized = re.sub(r'SQL \(audited reveal\)\n\[.*?\n\]', '<authorized terminal reveal>', data, flags=re.S)
            assert 'LEAK_REVEAL_7C' not in sanitized
            print('LIVE_NO_RAW reveal-run tracing_marker_count=0 authorized_terminal_reveal_separate=true', flush=True)
        else:
            dictionary = subprocess.run([__import__('sys').executable, str(OUT.parent/'evidence-7a/digest_dictionary_probe.py'), str(out/'audit.wal')], capture_output=True, text=True, check=True)
            (out/'dictionary-unsalted.txt').write_text(dictionary.stdout)
            assert 'RECOVERED' not in dictionary.stdout
            print('R1_7A_DICTIONARY candidates=100000 recovered=false SALT_REQUIRED=true', flush=True)
            # Document the explicitly retained salt-disclosure threat, too.
            assert hashlib.sha256(salt+frame(pin_sql)).hexdigest() == target
            print('R1_SALT_DISCLOSED known_salt_recovers_4711=true full_WAL_confidentiality=false', flush=True)
            multi = "SELECT 1; SELECT 'LEAK_MULTI_7A'"
            matching = [r['payload'] for r in rows if r['payload'].get('event_type') == 'EngineSafetyHardDeny' and r['payload'].get('statement_digest') == hashlib.sha256(salt+frame(multi)).hexdigest()]
            assert matching, 'missing complete-frame multi digest'
            assert all(p['statement_digest'] != hashlib.sha256(salt+b'SELECT 1').hexdigest() for p in matching)
            print('R2_LIVE engine_multi_hard_deny=true digest_matches_entire_frame=true first_statement_digest_matches=false', flush=True)
            blocks = [r['payload'] for r in rows if r['payload'].get('event_type') == 'StatementBlocked']
            assert any(p['reason_code'] == 'write_blocked' for p in blocks), blocks
            print(f'R3_LIVE signed_block_events={len(blocks)} policy_write_block_present=true', flush=True)
        return salt, target

if __name__ == '__main__':
    a, first = run('mysql-run', 3308)
    b, second = run('mysql-reveal-run', 3309, reveal=True)
    assert a != b and first != second
    print('R1_LIVE cross_run_salt_equal=false same_pin_wire_hash_equal=false', flush=True)
    print('LIVE_PROBE_EXIT=0', flush=True)
