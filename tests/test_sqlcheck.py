import pytest

from pg_guarded_mcp.policy import Policy
from pg_guarded_mcp.sqlcheck import Blocked, analyse, redact

P = Policy(allowed_schemas=("shop",))


@pytest.mark.parametrize(
    "sql,code",
    [
        ("", "empty"),
        ("SELEC 1", "parse_error"),
        ("DROP TABLE t", "not_select"),
        ("UPDATE t SET a = 1", "not_select"),
        ("SELECT 1; SELECT 2", "multi_statement"),
        ("WITH x AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM x", "data_modifying_cte"),
        ("WITH x AS (INSERT INTO t VALUES (1) RETURNING a) SELECT a FROM x", "data_modifying_cte"),
        ("SELECT a INTO t2 FROM t", "select_into"),
        ("SELECT a FROM t FOR SHARE", "row_lock"),
        ("SELECT a FROM t WHERE a IN (SELECT pg_sleep(1))", "denied_function"),
        ("SELECT pg_catalog.pg_read_file('x')", "denied_function"),
        ("SELECT nextval('s')", "denied_function"),
        ("SELECT phone_number FROM t", "sensitive_column"),
        ("SELECT a FROM t ORDER BY api_key", "sensitive_column"),
        ("SELECT count(*) FROM t WHERE user_email = 'x'", "sensitive_column"),
    ],
)
def test_blocked(sql, code):
    with pytest.raises(Blocked) as e:
        analyse(sql, P)
    assert e.value.code == code


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT a, b FROM t WHERE a = 1",
        "WITH r AS (SELECT a FROM t) SELECT count(*) FROM r",
        "SELECT emailed_at FROM t",  # 'emailed' is not 'email'
        "SELECT phones_supported FROM devices",
    ],
)
def test_allowed(sql):
    analyse(sql, P)


def test_star_and_ctes_recorded():
    a = analyse("WITH r AS (SELECT * FROM shop.orders) SELECT * FROM r", P)
    assert a.has_star and "r" in a.cte_names and ("shop", "orders") in a.relations


def test_redact():
    assert "alice" not in redact("SELECT 1 FROM t WHERE name = 'alice'")


def test_policy_load(tmp_path):
    f = tmp_path / "p.toml"
    f.write_text('[policy]\nallowed_schemas = ["a", "b"]\nmax_rows = 5\nmax_cost = 10\n')
    p = Policy.load(str(f))
    assert p.allowed_schemas == ("a", "b") and p.max_rows == 5 and p.max_cost == 10.0
