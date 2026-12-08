"""Offline PostgreSQL parser checks. These do NOT execute SQL or prove RLS."""
import json
from pathlib import Path

import pytest
from pglast.parser import parse_sql_json
from pglast import ast, parse_sql
from pglast.stream import RawStream


MIGRATION = Path(__file__).resolve().parents[2] / "supabase/migrations/202611250001_create_share_storage_schema.sql"
TABLES = {"files", "file_chunks", "file_permissions", "upload_sessions", "upload_chunks"}


def statements():
    return [node.stmt for node in parse_sql(MIGRATION.read_text(encoding="utf-8"))]


def test_postgres_syntax_and_transaction_boundary():
    nodes = statements()
    assert isinstance(nodes[0], ast.TransactionStmt)
    assert isinstance(nodes[-1], ast.TransactionStmt)
    assert RawStream()(nodes[0]) == "BEGIN"
    assert RawStream()(nodes[-1]) == "COMMIT"


def test_only_expected_new_tables_and_no_destructive_statements():
    nodes = statements()
    tables = {n.relation.relname for n in nodes if isinstance(n, ast.CreateStmt)}
    assert tables == TABLES
    allowed = (ast.TransactionStmt, ast.CreateStmt, ast.IndexStmt, ast.AlterTableStmt, ast.GrantStmt)
    assert all(isinstance(n, allowed) for n in nodes)
    assert all(n.relation.schemaname == "public" for n in nodes if isinstance(n, ast.CreateStmt))


def test_every_table_has_rls_and_explicit_privilege_revocation():
    nodes = statements()
    enabled = {n.relation.relname for n in nodes if isinstance(n, ast.AlterTableStmt)
               and "ENABLE ROW LEVEL SECURITY" in RawStream()(n)}
    assert enabled == TABLES
    revokes = [n for n in nodes if isinstance(n, ast.GrantStmt)]
    assert revokes and all(not n.is_grant for n in revokes)
    revoked_tables = {o.relname for n in revokes for o in n.objects}
    assert revoked_tables == TABLES
    rendered = " ".join(RawStream()(n) for n in revokes)
    assert all(role in rendered for role in ("PUBLIC", "anon", "authenticated"))


def test_foreign_keys_only_reference_existing_or_earlier_tables():
    tree = json.loads(parse_sql_json(MIGRATION.read_text(encoding="utf-8")))
    seen = {("auth", "users")}
    def walk(value):
        if isinstance(value, dict):
            if "Constraint" in value:
                target = value["Constraint"].get("pktable")
                if target:
                    assert (target["schemaname"], target["relname"]) in seen
            for child in value.values(): walk(child)
        elif isinstance(value, list):
            for child in value: walk(child)
    for statement in tree["stmts"]:
        table = statement["stmt"].get("CreateStmt")
        if table:
            seen.add((table["relation"]["schemaname"], table["relation"]["relname"]))
            walk(table)


@pytest.mark.parametrize("constraint,expression", [
    ("files_hash_length", "32"), ("files_signature_length", "384"),
    ("file_chunks_iv_length", "12"), ("file_chunks_hash_length", "32"),
    ("file_permissions_fek_length", "384"),
])
def test_binary_length_checks(constraint, expression):
    nodes = statements()
    checks = [element for n in nodes if isinstance(n, ast.CreateStmt)
              for element in n.tableElts if isinstance(element, ast.Constraint) and element.conname == constraint]
    assert len(checks) == 1
    rendered = RawStream()(checks[0])
    assert "octet_length" in rendered and f"= {expression}" in rendered


def test_recipient_chunk_and_iv_uniqueness():
    sql = " ".join(RawStream()(n) for n in statements())
    for invariant in ("UNIQUE (file_id, user_id)", "PRIMARY KEY (file_id, chunk_index)",
                      "UNIQUE (file_id, iv)", "PRIMARY KEY (upload_id, chunk_index)"):
        assert invariant in sql


def test_composite_foreign_keys_have_matching_unique_targets():
    tables = {n.relation.relname: n for n in statements() if isinstance(n, ast.CreateStmt)}
    target = tables['files']
    assert any(isinstance(e, ast.Constraint) and e.conname == 'files_owner_pair'
               and [k.sval for k in e.keys] == ['id', 'owner_id'] for e in target.tableElts)
    for table, name in [('file_permissions', 'file_permissions_owner'),
                        ('upload_sessions', 'upload_sessions_owner')]:
        fk = next(e for e in tables[table].tableElts if isinstance(e, ast.Constraint) and e.conname == name)
        assert fk.pktable.relname == 'files'
        assert [k.sval for k in fk.pk_attrs] == ['id', 'owner_id']
        assert len(fk.fk_attrs) == 2


def test_verification_script_contains_only_select_statements():
    path = MIGRATION.parents[1] / 'verification' / 'step4_schema_checks.sql'
    nodes = parse_sql(path.read_text(encoding='utf-8'))
    assert nodes
    assert all(isinstance(n.stmt, ast.SelectStmt) for n in nodes)
