begin;

-- Pin records are user-signed in the browser. The database controls who can
-- see or write a record; it is not the source of trust for its fingerprint.
create table public.file_trust_pins (
  account_id uuid not null references auth.users(id) on delete cascade,
  permission_id uuid not null references public.file_permissions(id) on delete cascade,
  granted_at timestamptz not null,
  file_id uuid not null references public.files(id) on delete cascade,
  peer_id uuid not null references auth.users(id) on delete restrict,
  purpose text not null check (purpose in ('recipient_encryption','sender_signing')),
  fingerprint text not null check (length(fingerprint)=44),
  signing_key_version text not null check (length(signing_key_version) between 1 and 64),
  signature text not null check (length(signature)=512),
  primary key (account_id, permission_id, granted_at, purpose)
);

-- Return a boolean only and bind every check to the caller's auth.uid().
create function trustbox_private.can_use_file_trust_pin(
  p_permission uuid, p_granted_at timestamptz, p_file uuid, p_peer uuid, p_purpose text
) returns boolean language sql stable security definer
set search_path = '' set row_security = off as $$
  select auth.uid() is not null and exists (
    select 1 from public.file_permissions p join public.files f on f.id=p.file_id
    where p.id=p_permission and p.file_id=p_file and p.granted_at=p_granted_at
      and p.revoked_at is null and p.user_id<>f.owner_id and f.status='ready'
      and ((f.owner_id=auth.uid() and p.user_id=p_peer and p_purpose='recipient_encryption')
        or (p.user_id=auth.uid() and f.owner_id=p_peer and p_purpose='sender_signing'))
  );
$$;
revoke all on function trustbox_private.can_use_file_trust_pin(uuid,timestamptz,uuid,uuid,text) from public, anon, authenticated;
grant execute on function trustbox_private.can_use_file_trust_pin(uuid,timestamptz,uuid,uuid,text) to authenticated;

alter table public.file_trust_pins enable row level security;
revoke all on public.file_trust_pins from public, anon, authenticated;
grant select, insert, update on public.file_trust_pins to authenticated;
create policy file_trust_pins_select on public.file_trust_pins for select to authenticated
  using (account_id=(select auth.uid()) and trustbox_private.can_use_file_trust_pin(permission_id,granted_at,file_id,peer_id,purpose));
create policy file_trust_pins_insert on public.file_trust_pins for insert to authenticated
  with check (account_id=(select auth.uid()) and trustbox_private.can_use_file_trust_pin(permission_id,granted_at,file_id,peer_id,purpose));
create policy file_trust_pins_update on public.file_trust_pins for update to authenticated
  using (account_id=(select auth.uid()) and trustbox_private.can_use_file_trust_pin(permission_id,granted_at,file_id,peer_id,purpose))
  with check (account_id=(select auth.uid()) and trustbox_private.can_use_file_trust_pin(permission_id,granted_at,file_id,peer_id,purpose));

-- Clear only pins attached to the particular revoked permission, on both sides.
create function trustbox_private.clear_revoked_file_trust_pins() returns trigger
language plpgsql security definer set search_path = '' set row_security = off as $$
begin
  if old.revoked_at is null and new.revoked_at is not null then
    delete from public.file_trust_pins where permission_id=new.id;
  end if;
  return new;
end;
$$;
revoke all on function trustbox_private.clear_revoked_file_trust_pins() from public, anon, authenticated;
create trigger clear_file_trust_pins_after_revoke after update of revoked_at on public.file_permissions
  for each row execute function trustbox_private.clear_revoked_file_trust_pins();

commit;
