-- PM-owned key lifecycle storage. Only encrypted private-key material reaches this table.
create table if not exists public.user_keyrings (
  user_id uuid primary key references auth.users(id) on delete cascade,
  encryption_public_key_jwk jsonb not null,
  signing_public_key_jwk jsonb not null,
  encrypted_private_key_bundle jsonb not null,
  key_version text not null default 'v1',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint user_keyrings_encryption_key_is_object check (jsonb_typeof(encryption_public_key_jwk) = 'object'),
  constraint user_keyrings_signing_key_is_object check (jsonb_typeof(signing_public_key_jwk) = 'object'),
  constraint user_keyrings_private_bundle_is_object check (jsonb_typeof(encrypted_private_key_bundle) = 'object')
);

alter table public.user_keyrings enable row level security;

create policy "users read their own encrypted keyring"
on public.user_keyrings for select to authenticated
using ((select auth.uid()) = user_id);

create policy "users insert their own encrypted keyring"
on public.user_keyrings for insert to authenticated
with check ((select auth.uid()) = user_id);

create policy "users update their own encrypted keyring"
on public.user_keyrings for update to authenticated
using ((select auth.uid()) = user_id)
with check ((select auth.uid()) = user_id);
