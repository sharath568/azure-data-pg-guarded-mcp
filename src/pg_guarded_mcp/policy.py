"""What the agent is allowed to do. Loaded from a TOML file; every field has a safe default."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DENY_FUNCTIONS = (
    # sleep / denial of service
    "pg_sleep", "pg_sleep_for", "pg_sleep_until",
    # file system and large objects
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_ls_logdir", "pg_ls_waldir",
    "lo_import", "lo_export", "lo_get", "lo_put", "lo_from_bytea", "lo_unlink",
    # other servers
    "dblink", "dblink_exec", "dblink_connect", "dblink_send_query",
    # settings and sessions
    "set_config", "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile",
    # functions that write even inside SELECT
    "nextval", "setval", "pg_advisory_lock", "pg_advisory_xact_lock", "pg_try_advisory_lock",
    "pg_notify", "txid_current", "pg_current_xact_id",
    # query-in-a-string escape hatches
    "query_to_xml", "query_to_xml_and_xmlschema", "cursor_to_xml", "table_to_xml",
)

DEFAULT_SENSITIVE = (
    r"(^|_)(email|e_mail|ssn|social_security|phone|mobile|password|passwd|pwd|secret|token"
    r"|api_key|card|cc_number|iban|dob|birth)($|_)"
)


@dataclass
class Policy:
    allowed_schemas: tuple[str, ...] = ("public",)
    max_rows: int = 200
    max_cost: float = 50_000.0  # planner cost units (EXPLAIN "Total Cost")
    statement_timeout_ms: int = 5_000
    sensitive_columns: str = DEFAULT_SENSITIVE
    deny_functions: tuple[str, ...] = DEFAULT_DENY_FUNCTIONS
    audit_log: str = "audit.jsonl"
    extra_deny_tables: tuple[str, ...] = field(default_factory=tuple)

    @property
    def sensitive_re(self) -> re.Pattern:
        return re.compile(self.sensitive_columns, re.IGNORECASE)

    @classmethod
    def load(cls, path: str | None) -> Policy:
        if not path:
            return cls()
        data = tomllib.loads(Path(path).read_text())
        p = data.get("policy", data)
        kw = {}
        for k in ("max_rows", "statement_timeout_ms"):
            if k in p:
                kw[k] = int(p[k])
        if "max_cost" in p:
            kw["max_cost"] = float(p["max_cost"])
        for k in ("allowed_schemas", "deny_functions", "extra_deny_tables"):
            if k in p:
                kw[k] = tuple(p[k])
        for k in ("sensitive_columns", "audit_log"):
            if k in p:
                kw[k] = str(p[k])
        return cls(**kw)
