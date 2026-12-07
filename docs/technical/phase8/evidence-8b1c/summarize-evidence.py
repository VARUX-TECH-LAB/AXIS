#!/usr/bin/env python3
"""8A canonicalization: stdout rows, byte sort, LF, no final newline."""
from pathlib import Path
import hashlib,json,re
p=Path(__file__).resolve().parent
def canonical(source,prefix,dest,contains=None):
    rows=[l.encode() for l in (p/source).read_text().splitlines() if l.startswith(prefix) and (contains is None or contains in l)]
    data=b'\n'.join(sorted(rows));(p/dest).write_bytes(data)
    return dict(count=len(rows),sha256=hashlib.sha256(data).hexdigest(),source=source,canonical=dest)
hashes={
 'pg_before':canonical('test-017-pg-golden-before-raw.txt','GOLDEN_PG ','pg-before-canonical.txt'),
 'pg_after':canonical('test-030-pg-golden-after-raw.txt','GOLDEN_PG ','pg-after-canonical.txt'),
 'mysql_before':canonical('test-018-mysql-golden-before-raw.txt','GOLDEN_MYSQL ','mysql-before-canonical.txt'),
 'mysql_after':canonical('test-031-mysql-golden-after-raw.txt','GOLDEN_MYSQL ','mysql-after-canonical.txt'),
 'ir_combined':canonical('test-029-final-harness-raw.txt','PG_IR_FINAL ','ir-final-canonical.txt'),
 'ir_baseline':canonical('test-029-final-harness-raw.txt','PG_IR_FINAL ','ir-baseline-canonical.txt','policy=baseline '),
 'ir_opaque_allow':canonical('test-029-final-harness-raw.txt','PG_IR_FINAL ','ir-opaque-allow-canonical.txt','policy=opaque_allow '),
}
# Keep the first-attempt hashes/deltas as historical evidence, and separately
# assert the completed fixture reproduces every legacy stdout byte.
hashes.update({
 'pg_restored_live':canonical('test-035-pg-golden-complete-fixture-raw.txt','GOLDEN_PG ','pg-restored-canonical.txt'),
 'pg_restored_fixture':canonical('test-042-pg-golden-frozen-fixture-raw.txt','GOLDEN_PG ','pg-restored-frozen-canonical.txt'),
 'mysql_continuation':canonical('test-043-mysql-golden-unchanged-raw.txt','GOLDEN_MYSQL ','mysql-continuation-canonical.txt'),
})
for key in ['pg_restored_live', 'pg_restored_fixture']:
    assert hashes[key]['count'] == 50
    assert (p/hashes[key]['canonical']).read_bytes() == (p/'pg-before-canonical.txt').read_bytes()
assert (p/'mysql-continuation-canonical.txt').read_bytes() == (p/'mysql-before-canonical.txt').read_bytes()
assert hashes['pg_before']['sha256']=='f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9'
assert (p/'mysql-before-canonical.txt').read_bytes()==(p/'mysql-after-canonical.txt').read_bytes()
(p/'golden-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
def rows(source):
    out={}
    for line in (p/source).read_text().splitlines():
        if line.startswith('GOLDEN_PG '):out[re.search(r'id=(\S+)',line)[1]]=(line,json.loads(line.split(' actual=',1)[1]))
    return out
a=rows('test-017-pg-golden-before-raw.txt');b=rows('test-030-pg-golden-after-raw.txt');changes=[];diff=[]
for key in sorted(a):
    if a[key][0]!=b[key][0]:
        changes.append(dict(id=key,before=a[key][1],after=b[key][1],fields={k:[a[key][1].get(k),b[key][1].get(k)] for k in a[key][1] if a[key][1].get(k)!=b[key][1].get(k)}))
        diff.extend([key,'OLD '+a[key][0],'NEW '+b[key][0],''])
(p/'pg-golden-changes.json').write_text(json.dumps(changes,indent=2)+'\n');(p/'pg-golden-changed-lines.txt').write_text('\n'.join(diff))
looser=[];shadow=[];summary=[]
for line in (p/'test-029-final-harness-raw.txt').read_text().splitlines():
    if line.startswith('CATALOG_FINAL_SUMMARY'):summary.append(line)
    elif line.startswith('CATALOG_FINAL '):
        if ' class=ir_looser ' in line:looser.append(line)
        if 'policy=baseline ' in line and 'legacy=Allow ir=RequireApproval ' in line and 'routine_shadowing' in line:shadow.append(line)
(p/'harness-summary.txt').write_text('\n'.join(summary)+'\nIR_LOOSER_ROWS='+str(len(looser))+'\n'+'\n'.join(looser)+'\n')
(p/'shadowing-allow-to-approval.txt').write_text('\n'.join(shadow)+'\n')
print(json.dumps(hashes,indent=2));print('historical_changed_PG_rows='+str(len(changes)));print('restored_changed_PG_rows=0');print('ir_looser='+str(len(looser)));print('shadowing_allow_to_approval='+str(len(shadow)))
