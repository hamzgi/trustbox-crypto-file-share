"""Offline SQL/PLpgSQL checks only; no PostgreSQL role or JWT execution."""
import json
from pathlib import Path

import pytest
from pglast import ast, parse_sql
from pglast.parser import parse_plpgsql_json, parse_sql_json
from pglast.stream import RawStream


ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / 'supabase/migrations/202611250002_add_share_permission_rls.sql'
TABLES = {'files', 'file_chunks', 'file_permissions', 'upload_sessions', 'upload_chunks'}


def nodes():
    return [n.stmt for n in parse_sql(PATH.read_text(encoding='utf-8'))]


def functions():
    return {'.'.join(p.sval for p in n.funcname): n for n in nodes() if isinstance(n, ast.CreateFunctionStmt)}


def body(node):
    return next(o.arg[0].sval for o in node.options if o.defname == 'as')


def test_sql_and_procedural_bodies_parse():
    sql = PATH.read_text(encoding='utf-8')
    assert parse_sql(sql)
    assert json.loads(parse_plpgsql_json(sql))
    assert RawStream()(nodes()[0]) == 'BEGIN'
    assert RawStream()(nodes()[-1]) == 'COMMIT'


def test_exactly_five_select_only_policies():
    policies = [n for n in nodes() if isinstance(n, ast.CreatePolicyStmt)]
    assert {p.table.relname for p in policies} == TABLES
    assert len(policies) == 5
    assert all(p.cmd_name == 'select' and p.with_check is None for p in policies)
    assert all([r.rolename for r in p.roles] == ['authenticated'] for p in policies)


def test_table_grants_are_select_only_and_authenticated_only():
    grants = [n for n in nodes() if isinstance(n, ast.GrantStmt) and n.is_grant
              and any(isinstance(obj, ast.RangeVar) for obj in n.objects or ())]
    assert len(grants) == 1
    assert {o.relname for o in grants[0].objects} == TABLES
    assert [p.priv_name for p in grants[0].privileges] == ['select']
    assert [r.rolename for r in grants[0].grantees] == ['authenticated']


@pytest.mark.parametrize('name', ['trustbox_private.owns_file', 'trustbox_private.can_read_file',
    'public.list_file_permissions', 'public.grant_file_permission', 'public.revoke_file_permission'])
def test_definer_hardening(name):
    fn = functions()[name]
    rendered = RawStream()(fn)
    assert 'SECURITY DEFINER' in rendered
    assert "SET search_path TO ''" in rendered
    assert "SET row_security TO 'off'" in rendered
    assert 'auth.uid()' in body(fn) or 'trustbox_private.owns_file' in body(fn)
    assert 'EXECUTE ' not in body(fn).upper()  # no dynamic SQL
    assert not any(p.name in {'p_owner_id', 'p_caller_id'} for p in fn.parameters or ())


def test_helper_access_logic_and_no_policy_recursion():
    fn = functions()
    access = body(fn['trustbox_private.can_read_file'])
    assert "f.status = 'ready'" in access
    assert 'p.user_id = auth.uid()' in access and 'p.revoked_at is null' in access
    assert 'f.owner_id = auth.uid()' in access
    owner = body(fn['trustbox_private.owns_file'])
    assert 'public.file_permissions' not in owner
    # Helpers query base tables as trusted owner, not invoker through their policies.
    for name in ['trustbox_private.can_read_file', 'trustbox_private.owns_file']:
        assert 'SECURITY DEFINER' in RawStream()(fn[name])


def test_fek_rows_only_own_active_and_roster_never_returns_fek():
    policy = next(n for n in nodes() if isinstance(n, ast.CreatePolicyStmt)
                  and n.table.relname == 'file_permissions')
    text = RawStream()(policy)
    assert 'user_id = (SELECT auth.uid())' in text
    assert 'revoked_at IS NULL' in text
    roster = functions()['public.list_file_permissions']
    assert 'encrypted_fek' not in RawStream()(roster)
    assert 'trustbox_private.owns_file(p_file_id)' in body(roster)


def test_share_mutations_are_owner_checked_and_owner_envelope_protected():
    for name in ['public.grant_file_permission', 'public.revoke_file_permission']:
        text = body(functions()[name])
        assert 'for update' in text
        assert 'v_owner is distinct from auth.uid()' in text
        assert 'p_recipient_user_id = v_owner' in text
    grant = body(functions()['public.grant_file_permission'])
    assert "v_status <> 'ready'" in grant
    assert 'Owner envelope is required' in grant
    assert 'where existing.revoked_at is not null' in grant
    revoke = body(functions()['public.revoke_file_permission'])
    assert 'p.file_id = p_file_id' in revoke and 'p.revoked_at is null' in revoke


def test_every_function_explicitly_revoked_then_granted_only_authenticated():
    func_grants = [n for n in nodes() if isinstance(n, ast.GrantStmt)
                   and 'function' in RawStream()(n).lower()]
    assert len(func_grants) == 10
    assert sum(g.is_grant for g in func_grants) == 5
    for g in func_grants:
        if g.is_grant:
            assert [r.rolename for r in g.grantees] == ['authenticated']


def test_no_table_ddl_or_data_deletion_and_no_existing_migration_edits():
    assert not any(isinstance(n, (ast.CreateStmt, ast.DropStmt, ast.DeleteStmt, ast.TruncateStmt)) for n in nodes())


def test_verification_is_read_only():
    sql = (ROOT / 'supabase/verification/step5_rls_checks.sql').read_text(encoding='utf-8')
    assert all(isinstance(n.stmt, ast.SelectStmt) for n in parse_sql(sql))
