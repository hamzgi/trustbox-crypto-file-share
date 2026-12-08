"""STEP 5.5 manual live test. No pytest collection, no automatic provisioning.
Run from repository root: python tests/share/step55_live.py --allow-live-writes
Requires httpx, PyJWT[crypto], pydantic-settings and existing API dependencies.
Never run with HTTP debug logging, tracing, a debugger or shell transcription.
"""
import argparse
import asyncio
import getpass
import logging
import sys
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps" / "api"))
import httpx
import jwt
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from app.core.auth import InvalidToken, CurrentUser, JwksVerifier, get_current_user, get_token_verifier
from app.core.config import Settings
from app.core.errors import install_error_handlers

FILE = "55b05500-0000-4000-8000-000000000001"
UPLOAD = "55b05500-0000-4000-8000-000000000002"
MARKER = {"step55_fixture": "trustbox-step55-v1"}
FEK = "\\x" + "22" * 384  # Synthetic bytes, not a real cryptographic envelope.


STAGE = "startup"


class CheckFailed(Exception):
    pass


def check(condition, label):
    if not condition:
        raise CheckFailed(label)


async def diagnose_invalid_token(token, settings):
    """Failure diagnostics only. Never authorizes access or prints claim values."""
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "ES256":
            return "header_algorithm_rejected"
        if not isinstance(header.get("kid"), str):
            return "header_kid_missing"
        if header.get("crit"):
            return "header_critical_extension_rejected"
        async with httpx.AsyncClient(timeout=20, trust_env=False, follow_redirects=False) as client:
            response = await client.get(settings.jwks_url)
            response.raise_for_status()
            keys = response.json()["keys"]
        matches = [key for key in keys if key.get("kid") == header["kid"]
                   and key.get("use", "sig") == "sig"
                   and key.get("alg", header["alg"]) == header["alg"]
                   and "verify" in key.get("key_ops", ["verify"])]
        if len(matches) != 1:
            return "jwks_matching_key_missing_or_ambiguous"
        public_key = jwt.PyJWK.from_dict(matches[0], algorithm="ES256").key
        claims = jwt.decode(token, public_key, algorithms=["ES256"],
                            issuer=settings.issuer, audience=settings.jwt_audience,
                            options={"require": ["sub", "iss", "aud", "exp"], "verify_nbf": True})
        from math import isfinite
        for name in ("exp", "nbf", "iat"):
            if name in claims and (isinstance(claims[name], bool)
                    or not isinstance(claims[name], (int, float)) or not isfinite(claims[name])):
                return "invalid_numeric_date_type"
        if not isinstance(claims["sub"], str):
            return "subject_not_string"
        try:
            UUID(claims["sub"])
        except (ValueError, TypeError, AttributeError):
            return "subject_not_uuid"
        return "not_reproduced_on_second_check"
    except jwt.InvalidIssuerError:
        return "issuer_mismatch_check_project_url"
    except jwt.InvalidAudienceError:
        return "audience_mismatch_expected_authenticated"
    except jwt.ExpiredSignatureError:
        return "token_expired_check_windows_clock"
    except jwt.ImmatureSignatureError:
        return "iat_or_nbf_in_future_check_windows_clock"
    except jwt.InvalidSignatureError:
        return "signature_mismatch"
    except jwt.MissingRequiredClaimError:
        return "required_claim_missing"
    except jwt.PyJWTError:
        return "jwt_format_or_claim_type_rejected"
    except Exception:
        return "diagnostic_fetch_or_key_error"


async def run():
    global STAGE
    STAGE = "configuration"
    logging.disable(logging.CRITICAL)
    url = input("Development Supabase URL: ").strip().rstrip("/")
    key = getpass.getpass("Publishable key (hidden): ")
    check(key.startswith("sb_publishable_"), "Only Publishable keys are accepted")
    settings = Settings(_env_file=None, app_env="test", auth_mode="jwks",
                        supabase_url=url, supabase_anon_key=key,
                        jwt_issuer=url + "/auth/v1", jwt_audience="authenticated",
                        jwt_algorithms=["ES256"])
    users, tokens = {}, {}
    for name in ("Alice", "Bob", "Charlie"):
        users[name] = str(UUID(input(f"{name} Auth UUID: ").strip()))
    check(len(set(users.values())) == 3, "Three distinct users required")
    verifier = JwksVerifier(settings)
    app = FastAPI()
    install_error_handlers(app)
    app.dependency_overrides[get_token_verifier] = lambda: verifier

    @app.get("/step55/private")
    async def private(user: CurrentUser = Depends(get_current_user)):
        return {"userId": str(user.user_id)}

    async with httpx.AsyncClient(base_url=url, timeout=20, trust_env=False,
                                 follow_redirects=False) as client:
        for name in users:
            email = input(f"{name} test email: ").strip()
            password = getpass.getpass(f"{name} password (hidden): ")
            STAGE = f"{name}: password login request"
            response = await client.post("/auth/v1/token?grant_type=password",
                                         headers={"apikey": key},
                                         json={"email": email, "password": password})
            password = None
            if response.status_code != 200:
                # Output only known fixed codes, never arbitrary upstream messages.
                hints = {
                    "invalid_credentials": "Check account existence, password and selected project",
                    "email_not_confirmed": "Confirm the test account email in Authentication > Users",
                    "email_provider_disabled": "Check email/password provider settings",
                    "provider_disabled": "Check email/password provider settings",
                    "user_banned": "Check test account ban status",
                    "over_request_rate_limit": "Wait before retrying; Auth rate limit reached",
                    "captcha_failed": "Check project Auth CAPTCHA configuration",
                    "unexpected_failure": "Check Supabase Auth logs in the dashboard",
                    "validation_failed": "Check login input format",
                }
                try:
                    error_body = response.json()
                    code = error_body.get("error_code") if isinstance(error_body, dict) else None
                except ValueError:
                    code = None
                safe_code = code if isinstance(code, str) and code in hints else "unclassified"
                hint = hints.get(safe_code, "Check URL/key project match and dashboard Auth logs")
                raise CheckFailed(f"{name}: password login HTTP {response.status_code}, code={safe_code}. {hint}")
            STAGE = f"{name}: login response parsing"
            payload = response.json()
            token = payload["access_token"]
            check(payload["user"]["id"] == users[name], f"{name}: login identity")
            check(jwt.get_unverified_header(token).get("alg") == "ES256", f"{name}: ES256 required")
            STAGE = f"{name}: STEP3 JWKS verification"
            try:
                verified_user = await verifier.verify(token)
            except InvalidToken:
                reason = await diagnose_invalid_token(token, settings)
                raise CheckFailed(f"{name}: STEP3 JWKS verification; reason={reason}") from None
            check(str(verified_user) == users[name], f"{name}: STEP3 verified UUID mismatch")
            # The isolated FastAPI route uses STEP3 dependencies; PM main.py is untouched.
            STAGE = f"{name}: isolated authenticated route"
            with TestClient(app) as api:
                ok = api.get("/step55/private", headers={"Authorization": "Bearer " + token})
                check(ok.status_code == 200 and ok.json() == {"userId": users[name]}, f"{name}: authenticated route")
            tokens[name] = token
            payload = response = None  # Do not retain refresh tokens / password responses.
            print(f"PASS {name}: login, ES256 signature, issuer, audience, expiration, UUID")
        STAGE = "invalid JWT rejection"
        token = tokens["Alice"]
        parts = token.split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        forged = ".".join(parts)
        with TestClient(app) as api:
            for bad in (None, "invalid.jwt.value", forged):
                r = api.get("/step55/private", headers={} if bad is None else {"Authorization": "Bearer " + bad})
                check(r.status_code == 401 and r.json().get("userId") is None, "Invalid JWT denied by STEP3")
        print("PASS STEP3 missing, malformed and tampered JWT rejection")

        async def request(who, method, path, **kwargs):
            global STAGE
            STAGE = "RLS request"
            headers = {"apikey": key, "Prefer": "return=representation"}
            if who:
                headers["Authorization"] = "Bearer " + tokens[who]
            r = await client.request(method, "/rest/v1/" + path, headers=headers, **kwargs)
            if r.status_code >= 400:
                try:
                    code = r.json().get("code")
                except ValueError:
                    code = None
                check(code != "42P17", "RLS recursion detected")
            return r

        async def rows(who, table, **filters):
            r = await request(who, "GET", table, params={"select": "*", **filters})
            check(r.status_code == 200 and isinstance(r.json(), list), f"{who}: {table} query")
            return r.json()

        async def rpc(who, name, recipient=None, grant=False):
            body = {"p_file_id": FILE}
            if recipient:
                body["p_recipient_user_id"] = users[recipient]
            if grant:
                keyrings = await rows("Bob", "user_keyrings", user_id="eq." + users["Bob"])
                check(len(keyrings) == 1, "Register Bob's dedicated test keyring before grant")
                body.update(p_encrypted_fek=FEK, p_recipient_key_version=keyrings[0]["key_version"])
            return await request(who, "POST", "rpc/" + name, json=body)

        async def roster():
            r = await rpc("Alice", "list_file_permissions")
            check(r.status_code == 200 and isinstance(r.json(), list), "Owner roster")
            result = r.json()
            check(all(set(row) == {"id", "user_id", "recipient_key_version", "granted_at", "revoked_at"} for row in result), "Roster must not expose FEKs")
            check({row["user_id"] for row in result} == {users["Alice"], users["Bob"]}, "Fixture roster identity")
            return result

        async def visible(who, allowed):
            for table in ("files", "file_chunks", "file_permissions"):
                data = await rows(who, table, **{("id" if table == "files" else "file_id"): "eq." + FILE})
                check(len(data) == (1 if allowed else 0), f"{who}: {table} visibility")
                if allowed and table == "file_permissions":
                    check(data[0]["user_id"] == users[who] and data[0]["revoked_at"] is None, f"{who}: only own active FEK")
                    expected = "\\x" + ("11" if who == "Alice" else "22") * 384
                    check(data[0]["encrypted_fek"] == expected, f"{who}: exact synthetic FEK")
                if allowed and table == "file_chunks":
                    check(data[0]["chunk_index"] == 0 and data[0]["object_key"] == "trustbox-step55-v1/final/0", "Exact fixture chunk")

        # Guard every mutation behind exact fixture identity and baseline checks.
        files = await rows("Alice", "files", id="eq." + FILE)
        check(len(files) == 1 and files[0]["owner_id"] == users["Alice"] and files[0]["status"] == "ready" and files[0]["metadata_envelope"] == MARKER, "Fixture identity guard")
        check(len(files) == 1, "Exactly one fixture file required")
        baseline = files[0]
        check(baseline["owner_id"] == users["Alice"] and baseline["status"] == "ready"
              and baseline["metadata_envelope"] == MARKER, "Fixture owner/status/marker mismatch")
        fixture_chunks = await rows("Alice", "file_chunks", file_id="eq." + FILE)
        check(len(fixture_chunks) == 1 and fixture_chunks[0]["chunk_index"] == 0
              and fixture_chunks[0]["object_key"] == "trustbox-step55-v1/final/0", "Fixture chunk mismatch")
        sessions = await rows("Alice", "upload_sessions", id="eq." + UPLOAD)
        check(len(sessions) == 1 and sessions[0]["file_id"] == FILE
              and sessions[0]["owner_id"] == users["Alice"], "Fixture upload mismatch")
        initial = await roster()
        check(len(initial) == 2 and {x["user_id"] for x in initial} == {users["Alice"], users["Bob"]},
              "Fixture permission identities mismatch")
        check(all(row["revoked_at"] is None for row in initial), "Fresh fixture required; manually clean/reseed after a failed run")
        for who in ("Alice", "Bob", "Charlie"):
            await visible(who, who != "Charlie")
            other = users["Bob"] if who == "Alice" else users["Alice"]
            check(await rows(who, "file_permissions", file_id="eq." + FILE, user_id="eq." + other) == [], "Other user's FEK denied")
            for table, field, value in (("upload_sessions", "id", UPLOAD), ("upload_chunks", "upload_id", UPLOAD)):
                data = await rows(who, table, **{field: "eq." + value})
                check(len(data) == (1 if who == "Alice" else 0), f"{who}: {table} owner only")
        for table, field, value in (("files", "id", FILE), ("file_chunks", "file_id", FILE), ("file_permissions", "file_id", FILE), ("upload_sessions", "id", UPLOAD), ("upload_chunks", "upload_id", UPLOAD)):
            r = await request(None, "GET", table, params={field: "eq." + value, "select": "*"})
            check(r.status_code in (401, 403) and r.json().get("code") == "42501", "Anonymous table access denied")
        r = await client.get("/rest/v1/files", headers={"apikey": key, "Authorization": "Bearer " + forged}, params={"id": "eq." + FILE})
        check(r.status_code == 401 and isinstance(r.json(), dict), "Supabase rejects forged JWT")
        print("PASS file/chunk/FEK visibility, roster projection, uploads, anonymous and forged JWT")
        for who in ("Bob", "Charlie"):
            for operation in ("grant_file_permission", "revoke_file_permission"):
                r = await rpc(who, operation, "Charlie" if operation.startswith("grant") else "Bob", operation.startswith("grant"))
                check(r.status_code == 403 and r.json().get("code") == "42501", f"{who}: {operation} denied")
                check(await roster() == initial, "Unauthorized RPC did not change roster")
                await visible("Bob", True)
                await visible("Charlie", False)
        for who in users:
            for patch in ({"owner_id": users["Charlie"]}, {"status": "failed", "completed_at": None}):
                r = await request(who, "PATCH", "files", params={"id": "eq." + FILE}, json=patch)
                check(r.status_code == 403 and r.json().get("code") == "42501", "Direct file mutation denied")
                check(await rows("Alice", "files", id="eq." + FILE) == [baseline], "File unchanged after denied patch")
        r = await rpc("Alice", "revoke_file_permission", "Alice")
        check(r.status_code == 400 and r.json().get("code") == "22023", "Owner permission revocation denied")
        check(await roster() == initial, "Owner revoke did not mutate permissions")
        r = await rpc("Alice", "revoke_file_permission", "Bob")
        check(r.status_code == 200, "Alice revoke")
        revoked = await roster()
        check(next(x for x in revoked if x["user_id"] == users["Bob"])["revoked_at"] is not None, "Revoke persisted")
        await visible("Bob", False)
        await visible("Alice", True)
        r = await rpc("Alice", "grant_file_permission", "Bob", True)
        check(r.status_code == 200 and r.json() == next(x["id"] for x in initial if x["user_id"] == users["Bob"]), "Alice regrant preserves permission identity")
        check(all(x["revoked_at"] is None for x in await roster()), "Regrant persisted")
        await visible("Bob", True)
        await visible("Charlie", False)
        check(await rows("Alice", "files", id="eq." + FILE) == [baseline], "File remains unchanged")
        print("PASS owner grant/revoke/regrant, denied RPC immutability, direct writes, no RLS recursion")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-live-writes", action="store_true", help="Explicitly authorize test-only Bob revoke/regrant in the selected development project")
    args = parser.parse_args()
    if not args.allow_live_writes:
        parser.error("Live execution requires --allow-live-writes after manual fixture review/creation")
    try:
        asyncio.run(run())
    except CheckFailed as error:
        print("FAIL: " + str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"FAIL: stage={STAGE}; interrupted by user", file=sys.stderr)
        return 1
    except Exception as error:
        # Class names and fixed stage labels only: never exception text or bodies.
        kind = type(error).__name__
        print(f"FAIL: stage={STAGE}; exception={kind}; sensitive details suppressed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
