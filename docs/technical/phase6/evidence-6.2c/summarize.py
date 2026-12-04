"""Reproduce counts and byte invariance without modifying production files."""
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
BASE = "35e04035daa67236a526bfc3533adbb0ea3526d7"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def count(name):
    source = (OUT / name).read_text()
    rows = re.findall(
        r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        source,
    )
    result = dict(zip(["passed", "failed", "ignored"], map(sum, zip(*(map(int, row) for row in rows)))))
    result["result_lines"] = len(rows)
    return result


names = ["workspace-baseline.txt", "workspace-final.txt", "mysql-baseline.txt",
         "receipt-candidate-initial.txt", "receipt-candidate-final.txt",
         "receipt-candidate-rust195.txt", "byte-baseline.txt"]
counts = {name: count(name) for name in names}
(OUT / "test-counts.json").write_text(json.dumps(counts, indent=2) + "\n")
assert counts["workspace-baseline.txt"] == counts["workspace-final.txt"]
assert counts["workspace-final.txt"]["passed"] == 781
assert counts["workspace-final.txt"]["failed"] == 0
assert counts["workspace-final.txt"]["ignored"] == 94
assert counts["mysql-baseline.txt"]["passed"] == 365
assert counts["mysql-baseline.txt"]["failed"] == 0
for name in ["receipt-candidate-final.txt", "receipt-candidate-rust195.txt"]:
    assert counts[name]["passed"] == 3 and counts[name]["failed"] == 1
    assert "FORGED_ACK commit_calls=1 wal_writes=0 receipt_issued=true" in (OUT / name).read_text()

pattern = r"^test ([A-Za-z0-9_:]+) \.\.\."
before = Counter(re.findall(pattern, (OUT / "workspace-baseline.txt").read_text(), re.M))
after = Counter(re.findall(pattern, (OUT / "workspace-final.txt").read_text(), re.M))
delta = {"added": list((after - before).elements()), "removed": list((before - after).elements())}
(OUT / "workspace-test-name-diff.json").write_text(json.dumps(delta, indent=2) + "\n")
assert not delta["added"] and not delta["removed"]

corpus = "tests/fixtures/golden-decision-corpus/decisions.jsonl"
invariants = {}
for file in [corpus, "crates/axis-policy/src/effective_policy.rs",
             "crates/axis-contract/src/effects.rs", "tests/fixtures/audit-historical-v0/audit.log",
             "tests/fixtures/audit-historical-v0/epochs.log", "tests/fixtures/audit-historical-v0/SHA256SUMS"]:
    old = subprocess.check_output(["git", "show", f"{BASE}:{file}"], cwd=ROOT)
    new = (ROOT / file).read_bytes()
    invariants[file] = {"before_sha256": sha(old), "after_sha256": sha(new), "byte_equal": old == new}
    assert old == new, file
data = (ROOT / corpus).read_bytes()
for protocol in ["mysql", "postgresql"]:
    lines = [line for line in data.splitlines(keepends=True) if json.loads(line)["protocol"] == protocol]
    invariants[f"golden-{protocol}"] = {"rows": len(lines), "sha256": sha(b"".join(lines))}
before = (OUT / "pg-before.jsonl").read_bytes()
after = (OUT / "pg-after.jsonl").read_bytes()
invariants["PG-generator"] = {"before_sha256": sha(before), "after_sha256": sha(after), "byte_equal": before == after}
assert before == after
assert b"67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9" in before
assert subprocess.run(["git", "diff", "--exit-code", BASE, "--", "src", "crates", "tests", "Cargo.toml", "Cargo.lock"], cwd=ROOT).returncode == 0
(OUT / "invariance.json").write_text(json.dumps(invariants, indent=2) + "\n")
print(json.dumps(counts, indent=2))
print("Production source, frozen corpus, historical fixture and PG output are unchanged.")
print("Receipt candidate is REJECTED; its expected adversarial assertion remains red.")
