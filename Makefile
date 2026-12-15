.PHONY: up down test test-db lint demo

up:
	docker compose up -d --wait

down:
	docker compose down -v

lint:
	ruff check .

test:
	pytest -m "not db" -q

test-db:
	pytest -m db -q

export PGHOST ?= localhost
export PGUSER ?= postgres
export PGPASSWORD ?= postgres

demo:
	psql -d postgres -tc "SELECT 1 FROM pg_database WHERE datname='shop'" | grep -q 1 || psql -d postgres -c "CREATE DATABASE shop"
	PGDATABASE=shop psql -q -f demo/schema.sql
	mkdir -p out
	PGDATABASE=shop PGUSER=mcp_reader PGPASSWORD=mcp_reader pg-guarded-mcp --policy demo/policy.toml suite demo/attacks.toml
