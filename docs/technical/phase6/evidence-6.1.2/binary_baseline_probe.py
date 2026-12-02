"""Run before the production edit. Real MySQL 8.4, unmodified binary defaults."""
import json, os, pathlib, socket, subprocess, tempfile, time
import pymysql
from pymysql.constants import CLIENT
repo = pathlib.Path.cwd()
with tempfile.TemporaryDirectory(prefix='axis612-before-') as directory:
    directory = pathlib.Path(directory)
    subprocess.run([repo/'target/debug/axis-evidence-keygen', '--out', directory/'keys'], check=True, stdout=subprocess.DEVNULL)
    key = next((directory/'keys').glob('*.private.json'))
    sock = socket.socket(); sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]; sock.close()
    env = {k:v for k,v in os.environ.items() if not k.startswith('AXIS_MYSQL_')}
    env['RUST_LOG'] = 'info'
    with open(directory/'stderr', 'w') as errors, open(directory/'stdout', 'w') as output:
        process = subprocess.Popen([repo/'target/debug/axis-mysql-tap', f'127.0.0.1:{port}', '127.0.0.1:3307', directory/'audit.wal', key], env=env, stdout=output, stderr=errors)
        try:
            for _ in range(100):
                if 'listening on' in (directory/'stderr').read_text(): break
                assert process.poll() is None
                time.sleep(.05)
            admin = pymysql.connect(host='127.0.0.1', port=3307, user='root', password='root', database='testdb', autocommit=True, ssl_disabled=True)
            with admin.cursor() as cur:
                cur.execute('SELECT VERSION()'); print(json.dumps({'server':cur.fetchone()[0]}))
                for table, engine in [('phase612_inno', 'InnoDB'), ('phase612_myisam','MyISAM')]:
                    cur.execute(f'DROP TABLE IF EXISTS {table}')
                    cur.execute(f'CREATE TABLE {table} (id INT PRIMARY KEY) ENGINE={engine}')
                    cur.execute(f'INSERT INTO {table} VALUES (1)')
            conn = pymysql.connect(host='127.0.0.1', port=port, user='testuser', password='testpass', database='testdb', autocommit=True, ssl_disabled=True, client_flag=CLIENT.MULTI_STATEMENTS, read_timeout=5)
            with conn.cursor() as cur:
                for sql in ['SELECT 1; SELECT 2', 'BEGIN', 'UPDATE phase612_inno SET id=2 WHERE id=1', 'UPDATE phase612_myisam SET id=2 WHERE id=1', 'CREATE TABLE phase612_ddl (id INT)', 'ROLLBACK']:
                    try:
                        cur.execute(sql); results = [cur.fetchall()]
                        while cur.nextset(): results.append(cur.fetchall())
                        print(json.dumps({'sql':sql, 'result':results, 'outcome':'server_reply'}))
                    except pymysql.MySQLError as error:
                        print(json.dumps({'sql':sql, 'error':error.args}))
            conn.close(); admin.close(); time.sleep(.3)
            records = [json.loads(line) for line in (directory/'audit.wal').read_text().splitlines()]
            print(json.dumps({'signed_events':len(records), 'engine_event_payloads':[v['payload'] for v in records if v['event_type']=='mysql_protocol_event']}))
        finally:
            process.terminate(); process.wait(timeout=5)
