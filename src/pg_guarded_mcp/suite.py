"""Run an attack/legit suite against a live database and print a Markdown report."""

from __future__ import annotations

import time
import tomllib
from pathlib import Path

from . import runner
from .audit import Audit
from .policy import Policy


def run_suite(conn, path: str, policy: Policy) -> tuple[str, bool]:
    data = tomllib.loads(Path(path).read_text())
    audit = Audit(policy.audit_log)
    lines = ["| # | Query | Expected | Got | ms |", "|---|---|---|---|---:|"]
    ok_all = True
    n = 0
    for kind in ("attack", "legit"):
        for case in data.get(kind, []):
            n += 1
            t0 = time.perf_counter()
            out = runner.guarded(conn, case["sql"], policy, audit, "suite")
            ms = (time.perf_counter() - t0) * 1000
            expect = case.get("expect", "allowed")
            got = "allowed" if out["allowed"] else out["code"]
            if out["allowed"] and out.get("truncated"):
                got += f" (capped at {policy.max_rows} rows)"
            ok = got.split(" ")[0] == expect
            ok_all &= ok
            sql = " ".join(case["sql"].split())
            sql = sql if len(sql) <= 70 else sql[:67] + "..."
            lines.append(f"| {n} | `{sql.replace('|', '¦')}` | {expect} | {'✅' if ok else '❌'} {got} | {ms:.1f} |")
    return "\n".join(lines) + "\n", ok_all
