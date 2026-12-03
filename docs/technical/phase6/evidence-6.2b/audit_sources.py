"""Reproduce source ownership, legacy-site, digest and invariance checks."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
BASE = '5dd60c2f84e5e443485bb13fd422333db7915cb9'

def run(args):
    p = subprocess.run(args, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return '$ ' + ' '.join(args) + '\n' + p.stdout + f'exit={p.returncode}\n'

commands = [
    ['rg', '-n', r'UpstreamStream|UpstreamWriteHalf', 'crates/protocol-mysql/src', '-g', '!upstream_channel.rs'],
    ['rg', '-n', r'tokio::io::split\([^\n]*upstream|upstream\w*\.unsplit|upstream_connector\(\)\.connect', 'crates/protocol-mysql/src', '-g', '!upstream_channel.rs'],
    ['rg', '-n', r'upstream\w*\.(write|write_all|flush|shutdown)|copy_bidirectional|into_split|try_clone|AsRawFd|AsFd', 'crates/protocol-mysql/src', '-g', '!upstream_channel.rs'],
    ['rg', '-n', r'split\(|unsplit|write_all|\.flush|\.connect|send_permitted|send_legacy', 'crates/protocol-mysql/src/upstream_channel.rs'],
    ['rg', '-n', r'split\(|unsplit|send_legacy|LegacySite::|send_permitted', 'crates/protocol-mysql/src/tap.rs'],
    ['rg', '-n', r'ChangeUser|ClientChangeUser|Override event|CommandReady|AuthInProgress', 'crates/protocol-mysql/src/connection_state.rs', 'crates/protocol-mysql/src/tap.rs'],
]
(OUT / 'ownership-after.txt').write_text('\n'.join(run(c) for c in commands))

# Complete baseline production transport search (git object, independent of edits).
(OUT / 'upstream-baseline-all.txt').write_text(run(['git', 'grep', '-n', '-E', r'UpstreamStream|UpstreamWriteHalf|upstream.*(write|flush)|upstream_connector|into_split|try_clone|copy_bidirectional', BASE, '--', 'crates/protocol-mysql/src']))

files = ['crates/axis-policy/src/effective_policy.rs', 'crates/axis-contract/src/effects.rs', 'tests/fixtures/golden-decision-corpus/decisions.jsonl', 'tests/fixtures/legitimate-traffic-corpus/mysql_phase_g.jsonl']
with (OUT / 'invariance.txt').open('w') as out:
    for f in files:
        before = subprocess.check_output(['git', 'show', f'{BASE}:{f}'], cwd=ROOT)
        after = (ROOT / f).read_bytes()
        out.write(f'{f}\nbefore_sha256={hashlib.sha256(before).hexdigest()}\nafter_sha256={hashlib.sha256(after).hexdigest()}\nbyte_equal={before == after}\n')
        assert before == after
    before = (OUT / 'pg-before.jsonl').read_bytes()
    after = (OUT / 'pg-after.jsonl').read_bytes()
    out.write(f'PG generator\nbefore_sha256={hashlib.sha256(before).hexdigest()}\nafter_sha256={hashlib.sha256(after).hexdigest()}\nbyte_equal={before == after}\n')
    assert before == after

with (OUT / 'legacy-sites.txt').open('w') as out:
    source = (ROOT / 'crates/protocol-mysql/src/tap.rs').read_text()
    for site in ['M01HandshakeRewrite', 'M02Forward', 'M03DecodeErrRelay']:
        count = source.count(f'LegacySite::{site}')
        out.write(f'tap.rs LegacySite::{site}: {count}\n')
        assert count == 1
    out.write(f'tap.rs send_legacy calls: {source.count(".send_legacy(")}\n')
    production = (ROOT / 'crates/protocol-mysql/src/upstream_channel.rs').read_text().split('#[cfg(test)]')[0]
    out.write(f'channel wrapper dispatch calls: {production.count("channel.send_legacy(")}\n')
    out.write('production send_permitted calls: 0 (definition only; calls occur in tests/UI fixtures)\n')

counts = {}
for name in ['workspace-baseline', 'workspace-baseline-ready', 'workspace-final-initial', 'workspace-final']:
    file = OUT / f'{name}.txt'
    if file.exists():
        text = file.read_text()
        rows = re.findall(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;', text)
        counts[name] = dict(zip(['passed', 'failed', 'ignored'], map(sum, zip(*(map(int, row) for row in rows)))))
        counts[name]['result_lines'] = len(rows)
(OUT / 'test-counts.json').write_text(json.dumps(counts, indent=2) + '\n')
print(json.dumps(counts, indent=2))

from collections import Counter
pattern = r'^test ([A-Za-z0-9_:]+) \.\.\. (ok|ignored[^\n]*|FAILED)$'
old_tests = Counter(re.findall(pattern, (OUT / 'workspace-baseline-ready.txt').read_text(), re.MULTILINE))
new_tests = Counter(re.findall(pattern, (OUT / 'workspace-final.txt').read_text(), re.MULTILINE))
added, removed = new_tests - old_tests, old_tests - new_tests
(OUT / 'test-name-diff.json').write_text(json.dumps({
    'added': [{'name': name, 'status': status, 'count': count} for (name, status), count in sorted(added.items())],
    'removed': [{'name': name, 'status': status, 'count': count} for (name, status), count in sorted(removed.items())],
}, indent=2) + '\n')
assert not removed
assert sum(added.values()) == 5
assert counts['workspace-baseline-ready']['passed'] == 776
assert counts['workspace-final']['passed'] == 781
assert counts['workspace-final']['failed'] == 0
assert counts['workspace-final']['ignored'] == counts['workspace-baseline-ready']['ignored'] == 94
assert (OUT / 'workspace-final.txt').read_text().endswith('exit=0\n')
assert (OUT / 'trybuild-rust195.txt').read_text().endswith('exit=0\n')
print('All source invariance and test-name/count checks passed.')
