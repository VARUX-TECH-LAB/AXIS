import hashlib

prefix = b"GOLDEN_PG id="
lines = sorted(
    line[line.index(prefix):]
    for line in open(
        "docs/technical/phase8/evidence-8a/invariants/golden-pg-50.txt", "rb"
    ).read().splitlines()
    if prefix in line
)
digest = hashlib.sha256(b"\n".join(lines)).hexdigest()
print(f"count={len(lines)}")
print(f"sha256={digest}")
