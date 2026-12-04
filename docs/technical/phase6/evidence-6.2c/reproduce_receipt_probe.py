"""Recreate the rejected experiment, capture logs outside the repo, then clean up.

Usage: python3 reproduce_receipt_probe.py [stable|1.95.0]
Exit 0 means the experiment reproduced its rejection, NOT that C1 passed.
The three controls pass and forged_ack_must_not_produce_receipt must FAIL.
Do not run concurrently with other Cargo commands or repository edits.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EV = Path(__file__).resolve().parent
ROOT = EV.parents[3]
TEST = ROOT / "crates/protocol-mysql/tests"
toolchain = sys.argv[1] if len(sys.argv) > 1 else "stable"
output = Path(tempfile.mkdtemp(prefix="axis62c-receipt-reproduce-"))
files = {
    TEST / "phase62c_candidate/mod.rs": "receipt-candidate.rs.txt",
    TEST / "phase62c_receipt_probe.rs": "phase62c_receipt_probe.rs.txt",
    TEST / "ui/phase62c_candidate/clone.rs": "clone.rs.txt",
    TEST / "ui/phase62c_candidate/private_fields.rs": "private_fields.rs.txt",
    TEST / "ui/phase62c_candidate/clone.stderr": "clone.stderr.txt",
    TEST / "ui/phase62c_candidate/private_fields.stderr": "private_fields.stderr.txt",
}
for file in files:
    if file.exists():
        raise SystemExit(f"Refusing to overwrite {file}")
try:
    for file, saved in files.items():
        file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(EV / saved, file)
    env = dict(os.environ, AXIS62C_EVIDENCE=str(output))
    command = ["cargo", f"+{toolchain}", "test", "-p", "protocol-mysql", "--test", "phase62c_receipt_probe", "--", "--nocapture"]
    with (output / "receipt-candidate.txt").open("w") as log:
        log.write("$ " + " ".join(command) + "\n")
        log.flush()
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        log.write(f"\nexit={result.returncode}\n")
    text = (output / "receipt-candidate.txt").read_text()
    assert result.returncode == 101
    assert "3 passed; 1 failed" in text
    assert "FORGED_ACK commit_calls=1 wal_writes=0 receipt_issued=true" in text
    assert "test sealed_fields_do_not_solve_ack_provenance ... ok" in text
    print(f"Rejected candidate reproduced; raw output: {output}")
finally:
    for file in files:
        file.unlink(missing_ok=True)
    for directory in [TEST / "phase62c_candidate", TEST / "ui/phase62c_candidate"]:
        if directory.exists():
            directory.rmdir()
