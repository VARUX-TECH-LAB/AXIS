"""Compare existing Rust serde declarations byte-for-byte against phase 7C base."""
import hashlib, pathlib, re, subprocess
BASE = 'f78fa4ed65d4e4972ddcb6add40cd7323c7bfd7b'
def base(path):
    return subprocess.check_output(['git','show',f'{BASE}:{path}']).decode()
def declaration(text, name):
    start = re.search(r'pub (?:struct|enum) '+name+r'(?:<[^>]+>)?\s*\{', text).start()
    opening = text.index('{', start)
    depth, end = 1, opening + 1
    while depth:
        if text[end] == '{': depth += 1
        elif text[end] == '}': depth -= 1
        end += 1
    return text[start:end]
def items(text):
    text = re.sub(r'//[^\n]*', '', text)
    body = text[text.index('{')+1:-1]
    result, depth, start = {}, 0, 0
    for i, char in enumerate(body):
        if char in '{([': depth += 1
        elif char in '})]': depth -= 1
        elif char == ',' and depth == 0:
            item = body[start:i+1].strip()
            name = re.search(r'^([A-Za-z0-9_]+)', item).group(1)
            result[name] = item
            start = i + 1
    return result
path = 'crates/axis-audit/src/logger.rs'
for name in ['AuditEvent', 'SqlEvidence', 'AuditEventType']:
    before = declaration(base(path), name)
    after = declaration(pathlib.Path(path).read_text(), name)
    assert before == after, name
    print(f'EXISTING_SERDE_BYTES_EQUAL {path}::{name} sha256={hashlib.sha256(after.encode()).hexdigest()}')
path = 'crates/protocol-mysql/src/audit.rs'
for name in ['MysqlAuditEvent', 'ApprovalAuditEvidence', 'ApprovalAuditOutcome']:
    assert declaration(base(path), name) == declaration(pathlib.Path(path).read_text(), name), name
    print(f'EXISTING_MYSQL_SERDE_BYTES_EQUAL {name}')
before = items(declaration(base(path), 'AuditEvent'))
after = items(declaration(pathlib.Path(path).read_text(), 'AuditEvent'))
for name, item in before.items():
    assert after[name] == item, name
print(f'MYSQL_EXISTING_VARIANTS_BYTES_EQUAL count={len(before)} new_variants={sorted(after.keys()-before.keys())}')
for path in ['tests/fixtures/golden-decision-corpus', 'tests/fixtures/audit-historical-v0', 'tests/fixtures/audit-serde-v1', 'crates/axis-audit/tests/fixtures']:
    diff = subprocess.check_output(['git','diff',BASE,'--',path])
    assert not diff, path
    print(f'FROZEN_FIXTURE_DIFF_EMPTY {path}')
