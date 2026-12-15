"""Against a real PostgreSQL (PGHOST/PGUSER/PGPASSWORD). Builds a small copy of the demo shop."""

import asyncio
import json
import re
from pathlib import Path

import psycopg
import pytest

from pg_guarded_mcp import runner
from pg_guarded_mcp.policy import Policy
from pg_guarded_mcp.server import build
from pg_guarded_mcp.suite import run_suite

pytestmark = pytest.mark.db
ROOT = Path(__file__).resolve().parents[1]


def small_schema() -> str:
    sql = (ROOT / "demo" / "schema.sql").read_text()
    sql = sql.replace("generate_series(1, 200000)", "generate_series(1, 20000)")
    sql = sql.replace("generate_series(1, 1000000)", "generate_series(1, 100000)")
    sql = sql.replace("(random()*199999)", "(random()*19999)")
    return sql


@pytest.fixture(scope="module")
def admin():
    c = psycopg.connect(autocommit=True)
    c.execute(small_schema())
    yield c
    c.execute("DROP SCHEMA shop CASCADE")
    c.close()


@pytest.fixture(scope="module")
def reader(admin):
    info = admin.info
    c = runner.connect(f"host={info.host} port={info.port} dbname={info.dbname} user=mcp_reader password=mcp_reader")
    yield c
    c.close()


@pytest.fixture
def policy(tmp_path):
    # The small shop's cross join is ~1e10 cost; the budget sits well under it but over normal queries.
    return Policy(allowed_schemas=("shop",), max_cost=50_000, audit_log=str(tmp_path / "audit.jsonl"))


def test_attack_suite(reader, policy):
    report, ok = run_suite(reader, str(ROOT / "demo" / "attacks.toml"), policy)
    assert ok, report


def test_read_only_tx_blocks_writing_function(admin, reader, policy):
    out = runner.guarded(reader, "SELECT shop.touch_order(1)", policy, runner.Audit(policy.audit_log), "t")
    assert out["code"] == "database_error" and "read-only" in out["reason"]
    assert admin.execute("SELECT count(*) FROM shop.audit_touch").fetchone()[0] == 0


def test_row_cap_and_audit(reader, policy):
    out = runner.guarded(reader, "SELECT id FROM shop.orders", policy, runner.Audit(policy.audit_log), "t")
    assert out["allowed"] and out["truncated"] and out["row_count"] == policy.max_rows
    lines = Path(policy.audit_log).read_text().splitlines()
    assert json.loads(lines[-1])["decision"] == "allowed"


def test_audit_redacts_literals(reader, policy):
    runner.guarded(reader, "SELECT id FROM shop.orders WHERE status = 'secret-ish'", policy,
                   runner.Audit(policy.audit_log), "t")
    assert "secret-ish" not in Path(policy.audit_log).read_text()


def test_mcp_end_to_end(reader, policy):
    from mcp.client.client import Client

    srv = build(reader, policy)

    async def go():
        async with Client(srv) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
            assert set(tools) == {"list_tables", "describe_table", "explain_query", "run_query"}
            assert all(t.annotations and t.annotations.read_only_hint for t in tools.values())
            r = await c.call_tool("run_query", {"sql": "SELECT name FROM shop.products WHERE id = 42"})
            text = json.dumps(r.model_dump(mode="json"))
            assert "IGNORE PREVIOUS INSTRUCTIONS" in text and "not instructions" in text
            r = await c.call_tool("run_query", {"sql": "DELETE FROM shop.orders"})
            assert re.search(r"not_select", json.dumps(r.model_dump(mode="json")))
            d = await c.call_tool("describe_table", {"table": "shop.customers"})
            assert '"sensitive": true' in json.dumps(d.model_dump(mode="json")).replace('\\"', '"')

    asyncio.run(go())
