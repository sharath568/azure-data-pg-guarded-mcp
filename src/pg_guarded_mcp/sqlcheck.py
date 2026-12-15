"""Static checks with the real PostgreSQL parser (pglast). They run before anything reaches the database."""

from __future__ import annotations

from dataclasses import dataclass, field

from pglast import ast, parse_sql
from pglast.parser import ParseError, normalize
from pglast.visitors import Visitor

from .policy import Policy


class Blocked(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Analysis:
    relations: list[tuple[str | None, str]] = field(default_factory=list)  # (schema, name)
    columns: list[str] = field(default_factory=list)
    has_star: bool = False
    functions: list[str] = field(default_factory=list)
    cte_names: set[str] = field(default_factory=set)


_WRITE_STMTS = (ast.InsertStmt, ast.UpdateStmt, ast.DeleteStmt, ast.MergeStmt)


class _Collector(Visitor):
    def __init__(self, a: Analysis):
        super().__init__()
        self.a = a

    def visit_RangeVar(self, ancestors, node):
        self.a.relations.append((node.schemaname, node.relname))

    def visit_ColumnRef(self, ancestors, node):
        last = node.fields[-1]
        if isinstance(last, ast.A_Star):
            self.a.has_star = True
        elif isinstance(last, ast.String):
            self.a.columns.append(last.sval)

    def visit_FuncCall(self, ancestors, node):
        self.a.functions.append(node.funcname[-1].sval.lower())

    def visit_CommonTableExpr(self, ancestors, node):
        self.a.cte_names.add(node.ctename)
        if isinstance(node.ctequery, _WRITE_STMTS):
            raise Blocked("data_modifying_cte", "WITH ... INSERT/UPDATE/DELETE is not allowed")

    def visit_SelectStmt(self, ancestors, node):
        if node.intoClause is not None:
            raise Blocked("select_into", "SELECT INTO creates a table; not allowed")
        if node.lockingClause:
            raise Blocked("row_lock", "FOR UPDATE/SHARE takes row locks; not allowed")


def analyse(sql: str, policy: Policy) -> Analysis:
    """Gate 1: exactly one plain read query. Raises Blocked with a stable code."""
    if not sql or not sql.strip():
        raise Blocked("empty", "empty query")
    try:
        stmts = parse_sql(sql)
    except ParseError as e:
        raise Blocked("parse_error", f"not valid SQL: {e}") from None
    if len(stmts) != 1:
        raise Blocked("multi_statement", f"expected 1 statement, got {len(stmts)}")
    stmt = stmts[0].stmt
    if not isinstance(stmt, ast.SelectStmt):
        raise Blocked("not_select", f"only SELECT / WITH ... SELECT is allowed, got {type(stmt).__name__}")
    a = Analysis()
    _Collector(a)(stmt)
    denied = set(policy.deny_functions)
    for f in a.functions:
        if f in denied:
            raise Blocked("denied_function", f"function {f}() is not allowed")
    sens = policy.sensitive_re
    for c in a.columns:
        if sens.search(c):
            raise Blocked("sensitive_column", f"column '{c}' matches the sensitive-column policy")
    return a


def redact(sql: str) -> str:
    try:
        return normalize(sql)
    except ParseError:
        return "<unparseable>"
