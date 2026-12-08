"""Static deployment guards. These do not replace live PostgreSQL/RLS tests."""
from pathlib import Path


def test_upload_completion_capability_is_server_only():
    sql = (Path(__file__).resolve().parents[2] / "supabase/migrations/202611300001_add_share_upload_api.sql").read_text()
    assert "auth.role() is distinct from 'service_role'" in sql
    signature = "public.finalize_verified_upload(uuid,uuid,text,jsonb)"
    assert f"revoke all on function {signature} from public, anon, authenticated" in sql
    assert f"grant execute on function {signature} to service_role" in sql
    assert "for update" in sql
    assert "s.completion_fingerprint = p_fingerprint" in sql
    assert "s.expires_at <= clock_timestamp()" in sql
    assert "signing_public_key_jwk = k.signing_public_key_jwk" in sql
    assert "preserve_keyring" in sql and "check_permission_key" in sql
    assert "Private bundle nonce reuse" in sql
