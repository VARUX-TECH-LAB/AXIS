#!/usr/bin/env python3
"""Save raw output, command, exit and aggregate counts (13.11 re-run copy).

Same contract as ../run-test.py but writes under ci-13-11.
"""
import json, os, re, subprocess, sys, time
from pathlib import Path

outdir = Path(__file__).resolve().parent
name = sys.argv[1]
cmd = sys.argv[2:]
env = os.environ.copy()
runtime = outdir / 'fixture-runtime.json'
if runtime.exists():
    fixture = json.loads(runtime.read_text())
    env['AXIS_PG_CUTOVER_TEST_CONNINFO'] = (
        f"host={fixture['socket']} port={fixture['port']} dbname=axis_shadow "
        "user=axis_catalog connect_timeout=2"
    )
    env.update(
        AXIS_PG_CATALOG_SOCKET=('/nonexistent-axis-8b1c-catalog'
                                if env.get('AXIS_CUTOVER_CATALOG_DOWN') else fixture['socket']),
        AXIS_PG_CATALOG_PORT=str(fixture['port']),
        AXIS_PG_CATALOG_DB='axis_shadow',
        AXIS_PG_CATALOG_USER='axis_catalog',
    )
start = time.time()
with (outdir / (name + '-raw.txt')).open('w') as f:
    result = subprocess.run(cmd, env=env, stdout=f, stderr=subprocess.STDOUT)
raw = (outdir / (name + '-raw.txt')).read_text()
counts = [tuple(map(int, m)) for m in re.findall(
    r'test result: .*? (\d+) passed; (\d+) failed; (\d+) ignored;', raw)]
summary = dict(command=cmd, exit_code=result.returncode,
               elapsed_seconds=round(time.time() - start, 2),
               passed=sum(c[0] for c in counts),
               failed=sum(c[1] for c in counts),
               ignored=sum(c[2] for c in counts))
(outdir / (name + '-result.json')).write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary))
sys.exit(result.returncode)
