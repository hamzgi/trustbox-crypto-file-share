// Isolated PostgreSQL/WASM, with minimal Supabase roles and auth.uid().
// This does not test hosted Auth, PostgREST, or other backend migrations.
import { PGlite } from '@electric-sql/pglite';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const alice = '00000000-0000-4000-8000-000000000001';
const bob = '00000000-0000-4000-8000-000000000002';
const migration = name => readFile(new URL(`../../supabase/migrations/${name}`, import.meta.url), 'utf8');

test('least privilege preserves owner-only keyring access', async () => {
  const db = new PGlite();
  try {
    await db.exec(`
      CREATE ROLE anon NOLOGIN; CREATE ROLE authenticated NOLOGIN;
      CREATE ROLE service_role NOLOGIN BYPASSRLS;
      CREATE SCHEMA auth; CREATE TABLE auth.users(id uuid PRIMARY KEY);
      CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS
        $$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
      GRANT USAGE ON SCHEMA auth, public TO anon, authenticated, service_role;
    `);
    await db.exec(await migration('202611220001_create_user_keyrings.sql'));
    // Reproduce broad defaults, including an inherited PUBLIC grant.
    await db.exec('GRANT ALL ON public.user_keyrings TO PUBLIC, anon, authenticated, service_role');
    await db.exec(await migration('20261205115742_tighten_user_keyring_privileges.sql'));
    await db.query('INSERT INTO auth.users VALUES ($1),($2)', [alice, bob]);
    const as = (role, user, operation) => db.transaction(async tx => {
      await tx.exec(`SET LOCAL ROLE ${role}`); // role is a test constant
      await tx.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [user ?? '']);
      return operation(tx);
    });
    const insert = (tx, id) => tx.query(`INSERT INTO public.user_keyrings
      (user_id, encryption_public_key_jwk, signing_public_key_jwk, encrypted_private_key_bundle)
      VALUES ($1, '{}', '{}', '{}')`, [id]);
    await as('authenticated', alice, tx => insert(tx, alice));
    await assert.rejects(as('authenticated', alice, tx => insert(tx, bob)), { code: '42501' });
    await as('authenticated', bob, tx => insert(tx, bob));
    const visible = await as('authenticated', alice, tx => tx.query('SELECT user_id FROM public.user_keyrings'));
    assert.deepEqual(visible.rows.map(row => row.user_id), [alice]);
    const update = await as('authenticated', alice, tx => tx.query("UPDATE public.user_keyrings SET encrypted_private_key_bundle='{\"note\":\"test\"}'::jsonb WHERE user_id=$1", [alice]));
    assert.equal(update.affectedRows, 1);
    const other = await as('authenticated', alice, tx => tx.query("UPDATE public.user_keyrings SET encrypted_private_key_bundle='{\"note\":\"test\"}'::jsonb WHERE user_id=$1", [bob]));
    assert.equal(other.affectedRows, 0);
    for (const query of ['DELETE FROM public.user_keyrings', 'TRUNCATE public.user_keyrings']) {
      await assert.rejects(as('authenticated', alice, tx => tx.exec(query)), { code: '42501' });
    }
    await assert.rejects(as('anon', null, tx => tx.query('SELECT * FROM public.user_keyrings')), { code: '42501' });
    const service = await as('service_role', null, tx => tx.query('SELECT user_id FROM public.user_keyrings'));
    assert.equal(service.rows.length, 2);
    const privileges = await db.query(`SELECT
      has_table_privilege('authenticated','public.user_keyrings','TRUNCATE') AS auth_truncate,
      has_table_privilege('anon','public.user_keyrings','SELECT') AS anon_select,
      has_table_privilege('service_role','public.user_keyrings','TRUNCATE') AS service_truncate`);
    assert.deepEqual(privileges.rows[0], { auth_truncate: false, anon_select: false, service_truncate: true });
  } finally {
    await db.close();
  }
});
