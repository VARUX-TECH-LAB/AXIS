import json
import sys
from pathlib import Path

# Resolve WAL path: arg1 > cwd/audit.wal > archive/pre-format-2026-08-29/audit.wal
_default_candidates = [
    Path.cwd() / "audit.wal",
    Path(__file__).resolve().parents[2] / "audit.wal",
    Path(__file__).resolve().parents[2] / "archive" / "pre-format-2026-08-29" / "audit.wal",
]
wal_path = Path(sys.argv[1]) if len(sys.argv) > 1 else next((p for p in _default_candidates if p.exists()), Path("audit.wal"))

prev = None
total = 0
broken = -1
missing_seq = 0
has_seq = 0
with open(wal_path, 'r', encoding='utf-8') as f:
    for i, line in enumerate(f, 1):
        s = line.strip()
        if not s:
            continue
        total += 1
        try:
            o = json.loads(s)
        except Exception as e:
            print('PARSE_FAIL line', i, e)
            broken = i
            break
        if 'previous_hash' not in o:
            print('MISSING previous_hash field at line', i)
            broken = i
            break
        ph = o.get('previous_hash')
        phv = None if ph is None else ph
        if phv != prev:
            print('PREVIOUS_HASH MISMATCH at line', i, 'expected', repr(prev), 'got', repr(phv))
            broken = i
            break
        if o.get('sequence_number') is not None:
            has_seq += 1
        else:
            missing_seq += 1
        prev = o.get('event_hash')
print('TOTAL', total, 'BROKEN_LINE', broken, 'missing_seq', missing_seq, 'has_seq', has_seq)
print('CHAIN_OK' if broken == -1 else 'CHAIN_BROKEN')
