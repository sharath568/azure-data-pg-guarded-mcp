# Changelog

## 0.1.0 — 2026-12-15
- MCP server (mcp 2.x, stdio) with four read-only tools: list_tables, describe_table, explain_query, run_query.
- Policy: allowed schemas, sensitive-column regex, function deny-list, EXPLAIN cost budget, row cap, statement timeout.
- Execution in a READ ONLY transaction through a server-side cursor; always rolled back.
- JSON Lines audit log with literals redacted.
- `check` and `suite` CLI commands; demo shop + 30-case attack/legit suite (24 attacks blocked, 6 allowed).
- 29 tests, including an end-to-end MCP client test against real PostgreSQL 16.
