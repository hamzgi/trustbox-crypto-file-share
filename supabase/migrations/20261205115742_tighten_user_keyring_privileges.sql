-- RLS does not restrict TRUNCATE; grant only the table operations used by
-- the existing owner-only policies. Service role and table owner retain access.
revoke all on table public.user_keyrings from public, anon, authenticated;
grant select, insert, update on table public.user_keyrings to authenticated;
