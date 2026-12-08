#!/usr/bin/env python3
"""Reproduce the throwaway PG 18.7 fixture for the 13.11 harness re-run.

Same recipe as ../fixture.py; writes its own logs/runtime under evidence-8b2 so
historical evidence files are not overwritten. No production credentials.
"""
from pathlib import Path
import argparse, json, subprocess, tempfile

p = Path(__file__).resolve().parent
evidence = p.parent
repo = Path(__file__).resolve().parents[4]
a = argparse.ArgumentParser()
a.add_argument('action', choices=['start', 'stop'])
args = a.parse_args()

def run(cmd, name):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (p / name).write_bytes(result.stdout)
    if result.returncode:
        raise SystemExit(f'{name}: exit {result.returncode}')

if args.action == 'start':
    version = subprocess.check_output(['postgres', '--version'], text=True)
    if '18.7' not in version:
        raise SystemExit('PG 18.7 required: ' + version)
    base = Path(tempfile.mkdtemp(prefix='axis-8b2-harness-'))
    data = base / 'data'
    sock = base / 'sock'
    sock.mkdir()
    run(['initdb', '-D', str(data), '-A', 'trust', '-U', 'axis_owner', '--no-locale', '-E', 'UTF8'], 'harness-initdb.txt')
    run(['pg_ctl', '-D', str(data), '-l', str(base / 'server.log'), '-o', f"-k {sock} -p 5497 -c listen_addresses=''", '-w', 'start'], 'harness-start.txt')
    (p / 'fixture-runtime.json').write_text(json.dumps(dict(data=str(data), socket=str(sock), port=5497), indent=2) + '\n')
    psql = ['psql', '-h', str(sock), '-p', '5497', '-U', 'axis_owner', '-v', 'ON_ERROR_STOP=1']
    run(psql + ['-d', 'postgres', '-c', 'CREATE DATABASE axis_shadow'], 'harness-createdb.txt')
    for sql in [
        repo / 'docs/technical/phase8/evidence-8b1b/fixture-schema.sql',
        Path('/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public/docs/technical/phase8/evidence-8b1c/fixture-a.sql'),
        Path('/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public/docs/technical/phase8/evidence-8b1c/fixture-c.sql'),
        Path('/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public/docs/technical/phase8/evidence-8b1c/fixture-golden.sql'),
    ]:
        run(psql + ['-d', 'axis_shadow', '-f', str(sql)], 'harness-' + sql.stem + '-load.txt')
    print('Fixture started. Run run-test.py; then fixture.py stop.')
else:
    fixture = json.loads((p / 'fixture-runtime.json').read_text())
    run(['pg_ctl', '-D', fixture['data'], '-m', 'fast', '-w', 'stop'], 'harness-stop.txt')
    print('Fixture stopped. Temporary data retained at ' + fixture['data'])
