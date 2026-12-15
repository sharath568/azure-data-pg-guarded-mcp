import os

import pytest


def test_package_imports():
    import importlib
    import pkgutil

    pkgs = [m.name for m in pkgutil.iter_modules(["src"])]
    assert pkgs, "no package under src/"
    importlib.import_module(pkgs[0])


@pytest.mark.db
def test_postgres_with_hypopg():
    import psycopg

    with psycopg.connect(os.getenv("PGDATABASE_DSN", ""), autocommit=True) as c:
        assert c.info.server_version >= 160000
        c.execute("CREATE EXTENSION IF NOT EXISTS hypopg")
