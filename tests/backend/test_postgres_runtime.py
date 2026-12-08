"""One pytest entry point for the separate real PostgreSQL runtime suite."""
import shutil
import subprocess
from pathlib import Path

import pytest


def test_isolated_postgres_migrations_and_rls():
    root=Path(__file__).resolve().parents[2]
    node=shutil.which("node")
    if not node or not (root/"tests/db/node_modules/@electric-sql/pglite/package.json").exists():
        pytest.skip("Local PostgreSQL suite needs Node and: npm ci --prefix tests/db")
    result=subprocess.run([node,"tests/db/postgres.test.mjs"],cwd=root,capture_output=True,text=True,
        encoding="utf-8",timeout=60,check=False)
    assert result.returncode == 0,result.stdout+result.stderr
