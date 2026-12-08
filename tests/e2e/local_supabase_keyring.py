"""Opt-in local Supabase Auth/PostgREST smoke test; never connects to a hosted project.

Usage: python tests/e2e/local_supabase_keyring.py --workdir <local-supabase-dir>
The isolated local database must already have the TrustBox migrations applied.
This creates synthetic local accounts; it does not delete existing local data.
"""
import argparse
import asyncio
import io
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "apps/api"), str(ROOT / "tests/backend"), str(ROOT / "tests/share")]

import httpx
from dotenv import dotenv_values
from app.core.config import Settings, get_settings
from app.main import create_app
from live_backend import bundle_keys


class SmokeFailure(Exception):
    pass


def check(condition, label):
    if not condition:
        raise SmokeFailure(label)


def local_settings(workdir):
    npx = shutil.which("npx")
    check(bool(npx) and (workdir / "supabase").is_dir(), "local_cli_or_workdir_missing")
    result = subprocess.run([npx, "--yes", "supabase", "status", "--workdir", str(workdir), "-o", "env"],
                            capture_output=True, text=True, timeout=45, check=False)
    check(result.returncode == 0, "local_supabase_not_ready")
    values = dotenv_values(stream=io.StringIO(result.stdout))
    url = urlsplit(values.get("API_URL") or "")
    # Never allow this write-capable test to target a remote project.
    check(url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost"}
          and not (url.username or url.password or url.query or url.fragment)
          and url.path in {"", "/"}, "local_supabase_url_required")
    check(bool(values.get("ANON_KEY") and values.get("SERVICE_ROLE_KEY")), "local_keys_missing")
    return Settings(_env_file=None, app_env="test", auth_mode="jwks", supabase_url=values["API_URL"],
                    supabase_anon_key=values["ANON_KEY"], supabase_service_role_key=values["SERVICE_ROLE_KEY"])


async def run(workdir):
    config = local_settings(workdir)
    public = config.supabase_anon_key.get_secret_value()
    service = config.supabase_service_role_key.get_secret_value()
    application = create_app(config)
    application.dependency_overrides[get_settings] = lambda: config
    actors = []
    async with httpx.AsyncClient(base_url=config.supabase_url, timeout=30, trust_env=False) as supabase, \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=application), base_url="http://api.local", timeout=30) as api:
        for _ in range(2):
            email = f"trustbox-{secrets.token_hex(12)}@example.invalid"
            password = secrets.token_urlsafe(24)
            response = await supabase.post("/auth/v1/admin/users", headers={"apikey": service, "Authorization": "Bearer " + service},
                                           json={"email": email, "password": password, "email_confirm": True})
            check(response.status_code in (200, 201), "local_user_create_failed")
            response = await supabase.post("/auth/v1/token?grant_type=password", headers={"apikey": public},
                                           json={"email": email, "password": password})
            check(response.status_code == 200, "local_login_failed")
            data = response.json()
            actors.append({"user_id": data["user"]["id"], "token": data["access_token"], "password": password})

        for actor in actors:
            ring, _, _ = bundle_keys(actor["password"])
            headers = {"Authorization": "Bearer " + actor["token"]}
            response = await api.post("/v1/keyring/initial", headers=headers, json=ring)
            check(response.status_code == 201, "initial_keyring_failed")
            check(response.json().get("userId") == actor["user_id"], "wrong_keyring_owner")
            check("createdAt" not in response.json() and "updatedAt" not in response.json(), "database_fields_exposed")
            check((await api.post("/v1/keyring/initial", headers=headers, json=ring)).status_code == 409, "duplicate_not_denied")
            check((await api.get("/v1/keyring/me", headers=headers)).status_code == 200, "keyring_read_failed")

        for actor in actors:
            response = await supabase.get("/rest/v1/user_keyrings?select=user_id",
                headers={"apikey": public, "Authorization": "Bearer " + actor["token"]})
            check(response.status_code == 200 and [r["user_id"] for r in response.json()] == [actor["user_id"]],
                  "keyring_rls_isolation_failed")
        response = await supabase.get("/rest/v1/user_keyrings?select=user_id", headers={"apikey": public})
        check(response.status_code in (401, 403), "anonymous_keyring_access_not_denied")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True, type=Path)
    args = parser.parse_args()
    try:
        asyncio.run(run(args.workdir.resolve()))
        print("Local Supabase keyring creation, duplicate rejection, reads and RLS: passed")
    except Exception as error:
        # Do not print response bodies, credentials, user identifiers or URLs.
        label = str(error) if isinstance(error, SmokeFailure) else type(error).__name__
        print("Local Supabase smoke test failed:", label, file=sys.stderr)
        raise SystemExit(1)
