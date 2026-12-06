#!/usr/bin/env python3
"""Phase 8A Q7 projection (NOT an IR extractor).

There is no PostgreSQL `extract_effects` in the production tree.  Only
`crates/protocol-mysql/src/effects.rs` exposes one.  The PG golden corpus is
therefore projected here from the *stored* classifier output in the fixture
(`request_context.query_type/operation/target`) plus simple SQL-shape markers.
This shows which rows would need more than one IR effect; it is not evidence
that a PG IR extractor ran.
"""

import json
import re
import sys

FIXTURE = "tests/fixtures/golden-decision-corpus/decisions.jsonl"

CTE_WRITE = re.compile(
    r"\bwith\s+([a-z_][\w]*)\s+as\s*\(\s*(insert\s+into|update|delete\s+from)\s+([a-z_][\w.]*)",
    re.IGNORECASE,
)
USING = re.compile(r"\busing\s+([a-z_][\w.]*)", re.IGNORECASE)


def effect_for(qt, op):
    qt = (qt or "").upper()
    op = (op or "").upper()
    if qt == "READ":
        return "Read"
    if qt == "DDL" or op == "DDL":
        return "Ddl"
    if qt == "WRITE":
        return "Write"
    return "N/A"


def main():
    rows = [json.loads(line) for line in open(FIXTURE) if line.strip()]
    rows = [r for r in rows if r.get("protocol") == "postgresql"]
    print("id\told_query_type\told_operation\told_target\tprojected_effect\tsecondary_relations\tdiff_note")
    for row in rows:
        ctx = row["input"].get("request_context") or {}
        target = ctx.get("target") or {}
        old_target = ".".join(
            part for part in (target.get("db"), target.get("schema"), target.get("table")) if part
        ) or "-"
        sql = row["input"].get("raw_input", "")
        notes = []
        secondary = []

        m = CTE_WRITE.search(sql)
        if m:
            cte_name, verb, relation = m.group(1), m.group(2).lower(), m.group(3)
            secondary.append(f"Write:{relation}")
            notes.append(f"hidden CTE {verb} on {relation}")
            if target.get("table") == cte_name:
                notes.append(f"old target is CTE alias '{cte_name}', not base relation")

        u = USING.search(sql)
        if u:
            relation = u.group(1)
            secondary.append(f"Read:{relation}")
            notes.append(f"USING relation {relation} is not the old target")

        if not ctx.get("query_type"):
            notes.append("no classifier output stored (normalization/policy-validation row)")
        if ctx.get("operation") == "UNKNOWN":
            notes.append("classification failed; no IR possible (fail-closed)")

        print(
            "\t".join(
                [
                    row["id"],
                    str(ctx.get("query_type") or "-"),
                    str(ctx.get("operation") or "-"),
                    old_target,
                    effect_for(ctx.get("query_type"), ctx.get("operation")),
                    ",".join(secondary) or "-",
                    "; ".join(notes) or "single-effect projection",
                ]
            )
        )


if __name__ == "__main__":
    sys.exit(main())
