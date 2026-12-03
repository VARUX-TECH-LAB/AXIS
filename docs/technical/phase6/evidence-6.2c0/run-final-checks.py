"""Run final C0 checks; lab must already be installed by host-lab.sh."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import uuid

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
env = os.environ.copy()
env['PATH'] = '/tmp/axis-phase6-2b-python/bin:' + env['PATH']
live_suffix = '-final' if not (OUT/'live-transport-final').exists() else '-rerun-'+uuid.uuid4().hex

steps = [
    ('workspace-final.txt', ['cargo', 'test', '--workspace'], {}),
    ('clippy.txt', ['cargo', 'clippy', '--workspace', '--', '-D', 'warnings'], {}),
    ('fmt.txt', ['cargo', 'fmt', '--all', '--check'], {}),
    ('crash-hooks.txt', ['cargo', 'test', '-p', 'axis-audit', '--features', 'crash-test-hooks', '--lib'], {}),
    ('trybuild-rust195-axis-audit.txt', ['cargo', '+1.95.0', 'test', '-p', 'axis-audit', '--test', 'receipt_ui'], {}),
    ('trybuild-rust195-axis-policy.txt', ['cargo', '+1.95.0', 'test', '-p', 'axis-policy', '--test', 'gate_ui'], {}),
    ('trybuild-rust195-protocol-mysql.txt', ['cargo', '+1.95.0', 'test', '-p', 'protocol-mysql', '--test', 'gate_ui', '--test', 'approval_receipt_boundary'], {}),
    ('mysql-final.txt', ['cargo', 'test', '--locked', '-p', 'protocol-mysql', '--features', 'test-support', '--tests', '--no-fail-fast', '--', '--include-ignored', '--test-threads=1'], {'AXIS_E2E':'1','AXIS_PHASE5A_MYSQL_PORT':'3311','AXIS_PHASE5A1_MYSQL_PORT':'3311','AXIS_PHASE5A2_MYSQL_PORT':'3312'}),
    ('live-transport-final.txt', ['cargo', 'test', '--locked', '-p', 'varux-db-guard', '--test', 'mysql_evidence_transport', '--', '--include-ignored', '--test-threads=1', '--nocapture'], {'AXIS_PHASE6_EVIDENCE_DIR':str(OUT/('live-transport'+live_suffix)), 'AXIS_PHASE5B3_EVIDENCE_DIR':str(OUT/('live-approval-fields'+live_suffix))}),
]
statuses = {}
for filename, command, extra in steps:
    path = OUT/filename
    if path.exists():
        shutil.copyfile(path,OUT/(filename.removesuffix('.txt')+'-before-checkpoint-hook.txt'))
    with path.open('w') as log:
        log.write('$ '+' '.join(command)+'\n'); log.flush()
        result = subprocess.run(command,cwd=ROOT,env=env|extra,stdout=log,stderr=subprocess.STDOUT)
    statuses[filename] = result.returncode
    (OUT/'final-exit-statuses.json').write_text(json.dumps(statuses,indent=2)+'\n')
    print(filename,result.returncode,flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
