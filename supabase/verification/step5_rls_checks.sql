-- Read-only catalog checks AFTER applying STEP 5. No fixtures/accounts created.
-- Expected five SELECT policies, all authenticated only.
select tablename, policyname, roles, cmd, qual, with_check
from pg_policies where schemaname='public'
and tablename in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by tablename;

-- Expected RLS=true; anon all=false; authenticated SELECT=true, writes=false.
select c.relname, c.relrowsecurity as rls_enabled, r.rolname, p.privilege,
       has_table_privilege(r.oid,c.oid,p.privilege) as allowed
from pg_class c join pg_namespace n on n.oid=c.relnamespace
cross join pg_roles r
cross join (values ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE'),('REFERENCES'),('TRIGGER')) p(privilege)
where n.nspname='public' and c.relkind='r'
and c.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
and r.rolname in ('anon','authenticated') order by c.relname,r.rolname,p.privilege;

-- Expected five hardened functions with trusted owner and empty search_path.
-- Review owner: must own the tables or have BYPASSRLS, with no untrusted members.
select n.nspname, p.proname, pg_get_function_identity_arguments(p.oid) as arguments,
       pg_get_userbyid(p.proowner) as owner, p.prosecdef as security_definer,
       p.proconfig, pg_get_function_result(p.oid) as return_type
from pg_proc p join pg_namespace n on n.oid=p.pronamespace
where (n.nspname='trustbox_private' and p.proname in ('owns_file','can_read_file'))
or (n.nspname='public' and p.proname in ('list_file_permissions','grant_file_permission','revoke_file_permission'))
order by n.nspname,p.proname;

-- Expected anon execute=false, authenticated execute=true.
select n.nspname,p.proname,r.rolname,has_function_privilege(r.oid,p.oid,'EXECUTE') as allowed
from pg_proc p join pg_namespace n on n.oid=p.pronamespace cross join pg_roles r
where r.rolname in ('anon','authenticated') and (
 (n.nspname='trustbox_private' and p.proname in ('owns_file','can_read_file')) or
 (n.nspname='public' and p.proname in ('list_file_permissions','grant_file_permission','revoke_file_permission')))
order by n.nspname,p.proname,r.rolname;

-- PUBLIC must have no explicit function EXECUTE grants.
select n.nspname,p.proname,a.privilege_type
from pg_proc p join pg_namespace n on n.oid=p.pronamespace
cross join lateral aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
where a.grantee=0 and (
 (n.nspname='trustbox_private' and p.proname in ('owns_file','can_read_file')) or
 (n.nspname='public' and p.proname in ('list_file_permissions','grant_file_permission','revoke_file_permission')));

-- Integration test PLAN ONLY (not executed; fixture/account approval required).
-- Fixture: Alice owns ready file F plus active owner FEK; Bob has active FEK;
-- Charlie has none. Alice also owns uploading file U with session/chunk rows.
-- Use real per-user JWTs with anon/publishable apikey, NOT SQL Editor admin SELECT.
-- Alice: F/U visible; own FEK visible; Bob FEK absent; roster contains Bob WITHOUT FEK.
-- Bob: F/chunks/own FEK visible; U/session/staging keys absent; Alice FEK absent.
-- Charlie: F/chunks/FEKs/sessions absent. anon: SELECT permission denied.
-- Alice grant/revoke Bob: succeeds; Bob/Charlie calls: SQLSTATE 42501.
-- Alice revoke self: SQLSTATE 22023. Cross-file grant by nonowner: 42501.
-- Direct table INSERT/UPDATE/DELETE, owner_id changes and completion forgery:
-- denied for ALL authenticated actors including Alice (no write grants/policies).
-- After committed revoke and a NEW request: Bob F/chunks/FEK absent.
-- Regrant Bob: new envelope replaces revoked row; active-row overwrite: 23505.
-- Repeat reads with multiple rows: must have no 42P17 recursion error.
-- Unknown recipient: FK failure; unknown key version currently requires API validation.
-- Check error-free reads before concluding an empty result proves denial.
-- Do not log FEK envelopes or bearer JWTs. Any mutations need separate approval.
