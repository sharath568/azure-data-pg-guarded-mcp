"""The MCP server: four read-only tools, every one routed through the guard."""

from __future__ import annotations

import argparse
import json
import os

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import runner
from .audit import Audit
from .policy import Policy

READ_ONLY = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)

INSTRUCTIONS = (
    "Read-only access to a PostgreSQL database behind a policy. Start with list_tables and describe_table. "
    "Use explain_query to check a query before run_query. Blocked queries return a code and a reason; "
    "fix the query rather than retrying it unchanged. Sensitive columns (emails, phones, tokens...) "
    "cannot be selected, and SELECT * is refused on tables that hold them. Results are capped."
)


def build(conn, policy: Policy) -> MCPServer:
    audit = Audit(policy.audit_log)
    srv = MCPServer("pg-guarded-mcp", instructions=INSTRUCTIONS, version="0.1.0")

    @srv.tool(annotations=READ_ONLY, description="List tables in the allowed schemas with estimated row counts.")
    def list_tables() -> dict:
        rows = conn.execute(
            "SELECT n.nspname, c.relname, c.reltuples::bigint, obj_description(c.oid) "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind IN ('r','p','v','m') AND n.nspname = ANY(%s) ORDER BY 1, 2",
            (list(policy.allowed_schemas),),
        ).fetchall()
        audit.write(tool="list_tables", decision="allowed", rows=len(rows))
        return {"tables": [{"schema": s, "table": t, "rows_estimate": max(int(n), 0), "comment": c}
                           for s, t, n, c in rows]}

    @srv.tool(annotations=READ_ONLY, description="Columns, types and indexes of one table ('schema.table').")
    def describe_table(table: str) -> dict:
        schema, _, name = table.rpartition(".")
        schema = schema or "public"
        if schema not in policy.allowed_schemas:
            audit.write(tool="describe_table", decision="blocked", code="schema_not_allowed", table=table)
            return {"allowed": False, "code": "schema_not_allowed", "reason": f"schema '{schema}' is not allowed"}
        cols = conn.execute(
            "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull "
            "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = %s AND c.relname = %s AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
            (schema, name),
        ).fetchall()
        if not cols:
            return {"allowed": False, "code": "unknown_table", "reason": f"{schema}.{name} not found"}
        idx = conn.execute("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = %s AND tablename = %s",
                           (schema, name)).fetchall()
        sens = policy.sensitive_re
        audit.write(tool="describe_table", decision="allowed", table=f"{schema}.{name}")
        return {
            "table": f"{schema}.{name}",
            "columns": [{"name": c, "type": t, "nullable": n, "sensitive": bool(sens.search(c))} for c, t, n in cols],
            "indexes": [{"name": i, "definition": d} for i, d in idx],
        }

    @srv.tool(annotations=READ_ONLY,
              description="Check a SELECT against the policy and return its estimated cost. Does not run it.")
    def explain_query(sql: str) -> dict:
        try:
            _, cost = runner.check(conn, sql, policy)
        except runner.Blocked as b:
            audit.write(tool="explain_query", sql=runner.redact(sql), decision="blocked", code=b.code)
            return {"allowed": False, "code": b.code, "reason": b.message}
        audit.write(tool="explain_query", sql=runner.redact(sql), decision="allowed", cost=cost)
        return {"allowed": True, "estimated_cost": cost, "budget": policy.max_cost, "max_rows": policy.max_rows}

    @srv.tool(annotations=READ_ONLY,
              description="Run one read-only SELECT. Capped rows, cost budget, timeout; every call is audited.")
    def run_query(sql: str) -> dict:
        return runner.guarded(conn, sql, policy, audit, "run_query")

    return srv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pg-guarded-mcp", description=__doc__)
    ap.add_argument("--dsn", default=os.getenv("DATABASE_URL", ""), help="libpq DSN (or PG* env vars)")
    ap.add_argument("--policy", help="policy.toml")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the MCP server on stdio (default)")
    c = sub.add_parser("check", help="check one query against the policy and print the verdict")
    c.add_argument("sql")
    s = sub.add_parser("suite", help="run an attack/legit suite (TOML) and print a Markdown report")
    s.add_argument("file")
    args = ap.parse_args(argv)
    policy = Policy.load(args.policy)
    conn = runner.connect(args.dsn)
    if args.cmd == "suite":
        from .suite import run_suite

        report, ok = run_suite(conn, args.file, policy)
        print(report)
        return 0 if ok else 1
    if args.cmd == "check":
        out = runner.guarded(conn, args.sql, policy, Audit(policy.audit_log), "cli")
        print(json.dumps(out, indent=2, default=str))
        return 0 if out.get("allowed") else 2
    build(conn, policy).run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
