"""Check raw C0 counts, named test deltas and frozen bytes; no source writes."""
from collections import Counter
from pathlib import Path
import hashlib
import json
import re
import subprocess

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
BASE = '36715785a1b5f50bc54484b4c56ce8f447ddce41'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def count(name):
    text = (OUT/name).read_text()
    rows = re.findall(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;', text)
    assert rows, name
    return dict(zip(['passed', 'failed', 'ignored'], map(sum, zip(*(map(int, row) for row in rows)))))


names = ['workspace-baseline.txt', 'workspace-final.txt', 'mysql-baseline.txt',
         'mysql-final.txt', 'receipt-initial.txt', 'receipt-final.txt',
         'trybuild-rust195-axis-audit-initial.txt', 'negative-public-constructor.txt',
         'trybuild-rust195-axis-audit.txt', 'trybuild-rust195-axis-policy.txt',
         'trybuild-rust195-protocol-mysql.txt', 'crash-hooks.txt', 'live-transport-final.txt']
counts = {name: count(name) for name in names}
(OUT/'test-counts.json').write_text(json.dumps(counts, indent=2)+'\n')
for prefix, added in [('workspace',9),('mysql',2)]:
    baseline = counts[f'{prefix}-baseline.txt']
    final = counts[f'{prefix}-final.txt']
    assert baseline['failed'] == final['failed'] == 0
    assert baseline['ignored'] == final['ignored']
    assert final['passed'] == baseline['passed']+added
    def tests(filename):
        return Counter(re.findall(r'^test ([A-Za-z0-9_:]+) \.\.\.', (OUT/filename).read_text(), re.M))
    before = tests(f'{prefix}-baseline.txt')
    after = tests(f'{prefix}-final.txt')
    delta = {'added':list((after-before).elements()), 'removed':list((before-after).elements())}
    (OUT/f'{prefix}-test-name-diff.json').write_text(json.dumps(delta,indent=2)+'\n')
    assert not delta['removed']
    assert len(delta['added']) == added

invariants = {}
for filename in ['tests/fixtures/golden-decision-corpus/decisions.jsonl',
                 'crates/axis-policy/src/effective_policy.rs', 'crates/axis-contract/src/effects.rs',
                 'tests/fixtures/audit-historical-v0/audit.log',
                 'tests/fixtures/audit-historical-v0/epochs.log',
                 'tests/fixtures/audit-historical-v0/SHA256SUMS']:
    before = subprocess.check_output(['git','show',f'{BASE}:{filename}'],cwd=ROOT)
    after = (ROOT/filename).read_bytes()
    invariants[filename] = {'before_sha256':sha(before),'after_sha256':sha(after),'byte_equal':before==after}
    assert before == after, filename
for label, before_name, after_name in [('PG generator','pg-before.jsonl','pg-after.jsonl'),
                                     ('version constants','versions-before.txt','versions-after.txt'),
                                     ('fixed signed WAL','wal-before/fixed.wal','wal-after/fixed.wal')]:
    before = (OUT/before_name).read_bytes()
    after = (OUT/after_name).read_bytes()
    invariants[label] = {'before_sha256':sha(before),'after_sha256':sha(after),'byte_equal':before==after}
    assert before == after, label
assert 'last_event_hash=b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0' in (OUT/'historical-after.txt').read_text()
assert b'67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9' in (OUT/'pg-after.jsonl').read_bytes()
for forbidden in ['axis-policy v','varux-db-guard v','protocol-mysql v']:
    assert forbidden not in (OUT/'cargo-tree-audit.txt').read_text()
assert all(code == 0 for code in json.loads((OUT/'final-exit-statuses.json').read_text()).values())
negative = json.loads((OUT/'negative-public-constructor-status.json').read_text())
assert negative['negative_exit'] != 0 and negative['source_restored']
assert negative['restored_sha256'] == sha((ROOT/'crates/axis-audit/src/logger.rs').read_bytes())
assert counts['receipt-initial.txt']['failed'] == 1
assert counts['trybuild-rust195-axis-audit-initial.txt']['failed'] == 1
assert counts['negative-public-constructor.txt']['failed'] == 1
(OUT/'invariance.json').write_text(json.dumps(invariants,indent=2)+'\n')
print(json.dumps(counts,indent=2))
print('Named baseline tests retained; +9 workspace / +2 MySQL tests; frozen bytes equal.')
print('Initial red runs and intentional negative control are separate raw files.')
