"""Final C3 gates. Run at repo root with the C0 disposable lab installed."""
from pathlib import Path
import hashlib, json, os, re, subprocess
OUT=Path(__file__).resolve().parent; ROOT=OUT.parents[3]
env=os.environ.copy();env['PATH']='/tmp/axis-phase6-2b-python/bin:'+env['PATH']
steps=[
 ('workspace-final.txt',['cargo','test','--workspace'],{}),
 ('clippy-final.txt',['cargo','clippy','--workspace','--','-D','warnings'],{}),
 ('fmt-final.txt',['cargo','fmt','--all','--check'],{}),
 ('fixed-wal-final.txt',['cargo','test','-p','axis-audit','fixed_wal_bytes','--','--nocapture'],{'AXIS_C0_WAL_OUT':str(OUT/'fixed-wal-final')}),
 ('historical-final.txt',['cargo','test','--test','audit_historical_fixture','--','--nocapture'],{}),
 ('golden-mysql-final.txt',['cargo','test','-p','protocol-mysql','--test','golden_decision_corpus','--','--nocapture'],{}),
 ('golden-pg-final.txt',['cargo','test','--test','golden_decision_corpus','--','--nocapture'],{}),
 ('trybuild-rust195-audit.txt',['cargo','+1.95.0','test','-p','axis-audit','--test','receipt_ui'],{}),
 ('trybuild-rust195-policy.txt',['cargo','+1.95.0','test','-p','axis-policy','--test','gate_ui'],{}),
 ('trybuild-rust195-protocol.txt',['cargo','+1.95.0','test','-p','protocol-mysql','--test','gate_ui','--test','approval_receipt_boundary'],{}),
 ('fault-final.txt',['cargo','test','-p','protocol-mysql','--features','test-support','--lib','--test','execution_evidence','--test','run_boundaries','--','--nocapture'],{'AXIS_C3_EVIDENCE_DIR':str(OUT/'fault-wals-final')}),
 ('mysql-final.txt',['cargo','test','--locked','-p','protocol-mysql','--features','test-support','--tests','--no-fail-fast','--','--include-ignored','--test-threads=1'],{'AXIS_E2E':'1','AXIS_PHASE5A_MYSQL_PORT':'3311','AXIS_PHASE5A1_MYSQL_PORT':'3311','AXIS_PHASE5A2_MYSQL_PORT':'3312'}),
 ('live-transport-final.txt',['cargo','test','--locked','-p','varux-db-guard','--test','mysql_evidence_transport','--','--include-ignored','--test-threads=1','--nocapture'],{'AXIS_PHASE6_EVIDENCE_DIR':str(OUT/'live-transport-final'),'AXIS_PHASE5B3_EVIDENCE_DIR':str(OUT/'live-approval-final')}),
]
statuses={}
for name,command,extra in steps:
 path=OUT/name;assert not path.exists(),f'never overwrite raw final evidence: {path}'
 with path.open('w') as log:
  log.write('$ '+' '.join(command)+'\n');log.flush();result=subprocess.run(command,cwd=ROOT,env=env|extra,stdout=log,stderr=subprocess.STDOUT)
 statuses[name]=result.returncode;(OUT/'final-status.json').write_text(json.dumps(statuses,indent=2)+'\n');print(name,result.returncode,flush=True)
 if result.returncode:raise SystemExit(result.returncode)
# PG generator is compared as actual stdout, separate from compiler diagnostics.
with (OUT/'pg-final.jsonl').open('wb') as stdout,(OUT/'pg-final-stderr.txt').open('wb') as stderr:
 result=subprocess.run(['cargo','run','--quiet','--bin','axis-generate-golden-pg'],cwd=ROOT,env=env,stdout=stdout,stderr=stderr)
statuses['pg-final.jsonl']=result.returncode
assert result.returncode==0
assert (OUT/'pg-before.jsonl').read_bytes()==(OUT/'pg-final.jsonl').read_bytes(),'STOP: PG output changed'
frozen=json.loads((OUT/'frozen-before.json').read_text())
for name,sha in frozen.items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==sha,f'STOP: frozen file changed: {name}'
def golden(filename):
 found={}
 for match in re.finditer(r'GOLDEN_MYSQL id=([^ ]+) [^\n]*? actual=(\{[^\n]+)',(OUT/filename).read_text()):found[match[1]]=json.loads(match[2])
 assert len(found)==12,(filename,len(found));return found
assert golden('golden-mysql-before.txt')==golden('golden-mysql-final.txt'),'STOP: MySQL golden output changed'
assert 'last_event_hash=b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0' in (OUT/'historical-final.txt').read_text()
assert (OUT/'fixed-wal-final/fixed.wal').read_bytes()==(ROOT/'crates/axis-audit/tests/fixtures/fixed-before.wal').read_bytes()
(OUT/'final-status.json').write_text(json.dumps(statuses,indent=2)+'\n');print('All final gates and frozen bytes passed.',flush=True)
