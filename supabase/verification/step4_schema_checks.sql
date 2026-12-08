-- READ ONLY. Run in the Supabase SQL Editor, never as a migration.
-- A. BEFORE migration: five target relations should be NULL.
-- AFTER migration: all five should resolve to public tables.
select name, to_regclass('public.' || name) as relation
from unnest(array['files','file_chunks','file_permissions',
                  'upload_sessions','upload_chunks']) as t(name);

-- Prerequisites: auth.users and uuid function present; both roles exist.
select to_regclass('auth.users') is not null as auth_users_exists,
       to_regprocedure('gen_random_uuid()') is not null as uuid_function_exists,
       exists(select 1 from pg_roles where rolname = 'anon') as anon_exists,
       exists(select 1 from pg_roles where rolname = 'authenticated') as authenticated_exists;

-- B. AFTER migration: 5 rows, rls_enabled=true, policies=0.
-- forced_rls=false is intentional: SQL Editor owner/admin bypass is not a user test.
select c.relname as table_name,
       pg_get_userbyid(c.relowner) as table_owner,
       c.relrowsecurity as rls_enabled,
       c.relforcerowsecurity as forced_rls,
       (select count(*) from pg_policy p where p.polrelid=c.oid) as policies
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname='public' and c.relkind='r'
  and c.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by c.relname;

-- Columns, SQL types, nullability and defaults. No application values are read.
select table_name, ordinal_position, column_name, data_type, udt_name,
       is_nullable, column_default
from information_schema.columns
where table_schema='public'
  and table_name in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by table_name, ordinal_position;

-- PK / UNIQUE / CHECK / FK definitions, validation and delete behavior.
-- All validated=true. FK actions are explicit in definition (RESTRICT/CASCADE).
select c.relname as table_name, k.conname as constraint_name,
       k.contype as constraint_type, k.convalidated as validated,
       k.condeferrable as deferrable, k.condeferred as initially_deferred,
       pg_get_constraintdef(k.oid, true) as definition
from pg_constraint k
join pg_class c on c.oid=k.conrelid
join pg_namespace n on n.oid=c.relnamespace
where n.nspname='public'
  and c.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by c.relname, k.contype, k.conname;

-- All indexes should be valid and ready; includes PK/UNIQUE backing indexes.
select t.relname as table_name, i.relname as index_name,
       x.indisvalid as valid, x.indisready as ready,
       x.indisunique as is_unique, pg_get_indexdef(i.oid) as definition
from pg_index x
join pg_class t on t.oid=x.indrelid
join pg_class i on i.oid=x.indexrelid
join pg_namespace n on n.oid=t.relnamespace
where n.nspname='public'
  and t.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by t.relname, i.relname;

-- Policy details: expected ZERO rows in STEP 4.
select tablename, policyname, permissive, roles, cmd, qual, with_check
from pg_policies
where schemaname='public'
  and tablename in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks');

-- Effective role permissions including PUBLIC and inherited grants.
-- Expected 70 rows (5 tables x 2 roles x 7 privileges), all allowed=false.
select c.relname as table_name, r.rolname as role_name,
       p.privilege, has_table_privilege(r.oid,c.oid,p.privilege) as allowed
from pg_class c
join pg_namespace n on n.oid=c.relnamespace
cross join pg_roles r
cross join (values ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),
                   ('TRUNCATE'),('REFERENCES'),('TRIGGER')) as p(privilege)
where n.nspname='public' and c.relkind='r'
  and c.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
  and r.rolname in ('anon','authenticated')
order by c.relname,r.rolname,p.privilege;

-- Explicit ACL entries: PUBLIC / anon / authenticated should be absent.
-- Other administrative role entries can legitimately exist.
select c.relname as table_name,
       case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end as grantee,
       a.privilege_type, a.is_grantable
from pg_class c
join pg_namespace n on n.oid=c.relnamespace
cross join lateral aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
where n.nspname='public'
  and c.relname in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
order by c.relname,grantee,a.privilege_type;

-- Column permissions: expected ZERO rows for PUBLIC / anon / authenticated.
select table_name, column_name, grantee, privilege_type
from information_schema.column_privileges
where table_schema='public'
  and table_name in ('files','file_chunks','file_permissions','upload_sessions','upload_chunks')
  and grantee in ('PUBLIC','anon','authenticated')
order by table_name,column_name,grantee;
