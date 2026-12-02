"""Derive counts and complete per-row flag comparisons from retained raw logs."""
import hashlib, json, pathlib, re
root = pathlib.Path(__file__).resolve().parent
counts = {}
for filename in ['workspace-before.txt', 'workspace-initial.txt', 'workspace-diagnostic.txt', 'workspace-test.txt', 'mysql84-matrix-initial.txt', 'binary-after.txt', 'corpus-before.txt', 'corpus-after.txt', 'mysql-transport-initial.txt', 'mysql-transport.txt']:
    text = (root/filename).read_text()
    rows = re.findall(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;', text)
    counts[filename] = {'passed':sum(int(row[0]) for row in rows), 'failed':sum(int(row[1]) for row in rows), 'ignored':sum(int(row[2]) for row in rows), 'result_lines':len(rows)}
(root/'test-counts.json').write_text(json.dumps(counts, indent=2)+'\n')
parsed = {}
for suffix in ['before', 'after']:
    lines = (root/f'corpus-{suffix}.txt').read_text().splitlines()
    parsed[suffix] = ([json.loads(line[10:]) for line in lines if line.startswith('FLAG_DIFF ')], [json.loads(line[14:]) for line in lines if line.startswith('LEGIT_SUMMARY ')])
assert parsed['before'] == parsed['after']
rows, summaries = parsed['after']
assert len(rows) == 246
with (root/'corpus-comparison.tsv').open('w') as target:
    target.write('corpus\tpolicy\tid\toff\ton\tchanged\toff_reason\ton_reason\n')
    for row in rows:
        target.write('\t'.join(str(row.get(key, '-')) for key in ['corpus','policy','id','off','on','changed','off_reason','on_reason'])+'\n')
(root/'corpus-summary.json').write_text(json.dumps({'before_after_measurements_identical':True, 'summaries':summaries, 'changed_rows':[row for row in rows if row['changed']]}, indent=2)+'\n')
before = (root/'pg-before.jsonl').read_bytes(); after = (root/'pg-after.jsonl').read_bytes()
assert before == after
ids = sorted(set(row['input']['policy_snapshot']['effective_policy_id'] for row in map(json.loads, before.splitlines()) if isinstance(row.get('input', {}).get('policy_snapshot'), dict) and row['input']['policy_snapshot'].get('effective_policy_id')))
(root/'pg-invariance.json').write_text(json.dumps({'byte_identical':True, 'sha256':hashlib.sha256(before).hexdigest(), 'effective_policy_ids':ids, 'engine_version':'axis-decision-engine/1', 'pg_version':'protocol-pg-invariants/1', 'mysql_before':'protocol-mysql-invariants/8','mysql_after':'protocol-mysql-invariants/9'},indent=2)+'\n')

wire = [json.loads(line.removeprefix('GOLDEN_WIRE_DIFF ')) for line in (root/'corpus-after.txt').read_text().splitlines() if line.startswith('GOLDEN_WIRE_DIFF ')]
assert len(wire) == 12
assert all(row['off']['outcome'] == row['on']['outcome'] for row in wire)
(root/'golden-wire.json').write_text(json.dumps(wire, indent=2)+'\n')
