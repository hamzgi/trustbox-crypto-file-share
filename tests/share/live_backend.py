"""Read-only readiness by default; explicit opt-in integration test for a dedicated project.

No users/migrations are provisioned, no existing files are deleted, no secrets
or account IDs are logged. Live verification uses the real HTTP API and R2,
with cryptography reference fixtures (not unfinished team browser modules).
"""
import argparse
import asyncio
import base64
import getpass
import hashlib
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"apps/api"),str(ROOT/"tests/backend")]
import httpx
import jwt
from dotenv import dotenv_values
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.core.auth import JwksVerifier
from app.core.config import Settings
from app.core.crypto import canonical, public_rsa, verify_completion
from app.core.file_models import CompleteRequest
from app.infrastructure.storage import R2Storage
from test_crypto_integration import fixture_payload

REQUIRED=("supabase_url","supabase_anon_key","supabase_service_role_key",
    "r2_endpoint","r2_bucket","r2_access_key_id","r2_secret_access_key","cors_origins")
SERVER_RPCS=("finalize_verified_upload","list_upload_cleanup_candidates","claim_upload_cleanup")


class LiveFailure(Exception): pass


def require(condition,label):
    if not condition: raise LiveFailure(label)


def load_settings(env_file=None):
    if env_file is None: return Settings()
    require(env_file.is_file(),'explicit_test_settings_file_missing')
    # Preserve production Settings precedence. The live tool instead pins every
    # field to the explicit file/default so inherited shared-project keys cannot
    # silently replace a dedicated test target. No environment interpolation.
    values=Settings.model_construct().model_dump()
    for key,value in dotenv_values(env_file,interpolate=False).items():
        name=key.lower()
        if name in values and value is not None:
            values[name]=json.loads(value) if name in {'cors_origins','jwt_algorithms'} else value
    return Settings(_env_file=None,**values)


def validate_api_url(url):
    p=urlsplit(url)
    require(bool(p.hostname) and not (p.username or p.password or p.query or p.fragment)
        and p.path in {"","/"} and (p.scheme=="https" or
        p.scheme=="http" and p.hostname in {"127.0.0.1","localhost","::1"}),"invalid_api_url")


def validate_storage_url(url,settings):
    actual,expected=urlsplit(url),urlsplit(settings.r2_endpoint)
    require(actual.scheme=="https" and actual.netloc==expected.netloc
        and actual.path.startswith("/"+settings.r2_bucket+"/")
        and not actual.fragment,"unexpected_storage_url")


async def preflight(settings,*,transport=None,storage_factory=R2Storage):
    result={"configured":{name:bool(getattr(settings,name)) for name in REQUIRED},
        "jwt":{"jwks_mode":settings.auth_mode=="jwks","audience_set":bool(settings.jwt_audience),
            "project_issuer":bool(settings.supabase_url and settings.issuer==settings.supabase_url.rstrip('/')+'/auth/v1')},
        "checks":{},"server_rpcs":{},"r2":"not_configured",
        # This read-only probe cannot establish application-level readiness.
        "not_verified":["v2_empty_file_database_rule","hosted_rls_and_real_user_workflow",
                        "api_and_storage_cors_or_deployment_protection"]}
    if settings.supabase_url and settings.supabase_anon_key:
        headers={"apikey":settings.supabase_anon_key.get_secret_value()}
        if settings.supabase_service_role_key:
            key=settings.supabase_service_role_key.get_secret_value()
            headers={"apikey":key}
            if not key.startswith('sb_secret_'): headers['Authorization']='Bearer '+key
        async with httpx.AsyncClient(timeout=10,follow_redirects=False,trust_env=False,transport=transport) as client:
            paths={"auth_settings":"/auth/v1/settings","jwks":"/auth/v1/.well-known/jwks.json",
                "file_snapshot_column":"/rest/v1/files?select=signing_public_key_jwk&limit=0",
                "completion_column":"/rest/v1/upload_sessions?select=completion_fingerprint&limit=0"}
            for label,path in paths.items():
                try:
                    response=await client.get(settings.supabase_url.rstrip('/')+path,headers=headers)
                    item={"http":response.status_code}
                    if label=='auth_settings' and response.status_code==200:
                        try: item['email_password_enabled']=response.json().get('external',{}).get('email') is True
                        except (ValueError,AttributeError): item['email_password_enabled']=False
                    if response.status_code != 200:
                        try: code=response.json().get("code")
                        except (ValueError,AttributeError): code=None
                        if code in {"42703","42501","PGRST202","PGRST204"}: item["code"]=code
                    result["checks"][label]=item
                except httpx.HTTPError: result["checks"][label]={"unavailable":True}
            if settings.supabase_service_role_key:
                try:
                    response=await client.get(settings.supabase_url.rstrip('/')+'/rest/v1/',headers=headers)
                    paths=response.json().get("paths",{}) if response.status_code==200 else {}
                    result["server_rpcs"]={name:"/rpc/"+name in paths for name in SERVER_RPCS}
                except (httpx.HTTPError,ValueError,AttributeError):
                    result["server_rpcs"]={name:False for name in SERVER_RPCS}
    if all(result["configured"][name] for name in ("r2_endpoint","r2_bucket","r2_access_key_id","r2_secret_access_key")):
        try:
            storage=storage_factory(settings)
            await asyncio.to_thread(storage.client.head_bucket,Bucket=storage.bucket)
            result["r2"]="head_bucket_passed"
        except Exception: result["r2"]="unavailable_or_not_authorized"
    result["ready_for_live"]=all(result["configured"].values()) and all(result["jwt"].values()) and (
        all(result["checks"].get(name,{}).get("http")==200 for name in
            ("auth_settings","jwks","file_snapshot_column","completion_column"))
        and result['checks'].get('auth_settings',{}).get('email_password_enabled') is True
        and all(result["server_rpcs"].get(name,False) for name in SERVER_RPCS)
        and result["r2"]=="head_bucket_passed")
    return result


def bundle_keys(password,existing=None):
    """Reference test-client key handling only; plaintext keys remain in memory."""
    if existing:
        require(existing["keyVersion"]=="v1","test_key_version_requires_v1")
        bundle=existing["encryptedPrivateKeyBundle"]; kdf=bundle["kdf"]
    else:
        kdf={"algorithm":"PBKDF2","hash":"SHA-256","iterations":600000,
            "salt":base64.b64encode(os.urandom(16)).decode()}
    require(kdf["algorithm"]=="PBKDF2" and kdf["hash"]=="SHA-256"
        and 600000<=kdf["iterations"]<=10000000,"invalid_test_bundle_kdf")
    key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=base64.b64decode(kdf["salt"],validate=True),
        iterations=kdf["iterations"]).derive(password.encode())
    if existing:
        raw=AESGCM(key).decrypt(base64.b64decode(bundle["iv"]),base64.b64decode(bundle["ciphertext"]),None)
        value=json.loads(raw)
        require(value["formatVersion"]==1,"invalid_test_bundle_version")
        keys=[serialization.load_der_private_key(base64.b64decode(value[name]),password=None)
            for name in ("encryptionPrivateKeyPkcs8","signingPrivateKeyPkcs8")]
        return existing,*keys
    encryption,signing=[rsa.generate_private_key(public_exponent=65537,key_size=3072) for _ in range(2)]
    value={"formatVersion":1}
    for name,private in [("encryptionPrivateKeyPkcs8",encryption),("signingPrivateKeyPkcs8",signing)]:
        value[name]=base64.b64encode(private.private_bytes(serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption())).decode()
    iv=os.urandom(12)
    bundle={"formatVersion":1,"kdf":kdf,"iv":base64.b64encode(iv).decode(),
        "ciphertext":base64.b64encode(AESGCM(key).encrypt(iv,canonical(value),None)).decode()}
    public=lambda key:json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    enc=public(encryption); enc.update(alg="RSA-OAEP-256",key_ops=["encrypt"])
    request={"encryptionPublicKeyJwk":enc,"signingPublicKeyJwk":public(signing),
        "encryptedPrivateKeyBundle":bundle,"keyVersion":"v1"}
    return request,encryption,signing


@dataclass
class Actor:
    token:str=field(repr=False)
    user_id:str=field(repr=False)
    keyring:dict|None=field(default=None,repr=False)
    encryption:object=field(default=None,repr=False)
    signing:object=field(default=None,repr=False)
    register:bool=False


async def verify_live(settings,api_url,report):
    """Only invoked after the CLI's dedicated-environment and write guards."""
    validate_api_url(api_url)
    def passed(name): report["checks"].append({"name":name,"status":"passed"})
    async with httpx.AsyncClient(timeout=30,follow_redirects=False,trust_env=False) as network:
        async with httpx.AsyncClient(base_url=api_url,timeout=30,follow_redirects=False,trust_env=False) as api:
            async def call(actor,method,path,**kwargs):
                return await api.request(method,path,headers={"Authorization":"Bearer "+actor.token},**kwargs)
            require((await api.get('/health')).status_code==200,"api_health")
            origin=settings.cors_origins[0]
            cors=await api.options('/v1/uploads',headers={"Origin":origin,"Access-Control-Request-Method":"POST",
                "Access-Control-Request-Headers":"authorization,content-type"})
            require(cors.status_code==200 and cors.headers.get('access-control-allow-origin')==origin,"api_cors")
            async def storage_cors(url,method):
                headers={'Origin':origin,'Access-Control-Request-Method':method}
                if method=='PUT': headers['Access-Control-Request-Headers']='content-type'
                response=await network.options(url,headers=headers)
                methods={m.strip().upper() for m in response.headers.get('access-control-allow-methods','').split(',')}
                require(response.status_code in {200,204} and method in methods and
                    response.headers.get('access-control-allow-origin') in {origin,'*'},'r2_browser_cors_failed')
            actors={}; verifier=JwksVerifier(settings)
            # Resolve every login/key bundle before creating any keyring/file.
            for name in ('Alice','Bob','Charlie'):
                report['stage']='login_'+name.lower()
                email=getpass.getpass(name+' dedicated test email (hidden): ')
                password=getpass.getpass(name+' password / test bundle password (hidden): ')
                response=await network.post(settings.supabase_url.rstrip('/')+'/auth/v1/token?grant_type=password',
                    headers={'apikey':settings.supabase_anon_key.get_secret_value()},json={'email':email,'password':password})
                require(response.status_code==200,'test_account_login_failed')
                token=response.json()['access_token']; actor=Actor(token,str(await verifier.verify(token)))
                if name!='Charlie':
                    existing=await call(actor,'GET','/v1/keyring/me')
                    require(existing.status_code in {200,404},'keyring_read_failed')
                    actor.keyring,actor.encryption,actor.signing=bundle_keys(password,existing.json() if existing.status_code==200 else None)
                    actor.register=existing.status_code==404
                actors[name]=actor; password=None; passed('jwt_'+name.lower())
            require(len({a.user_id for a in actors.values()})==3,'distinct_test_accounts_required')
            alice,bob,charlie=(actors[name] for name in ('Alice','Bob','Charlie'))
            report['stage']='keyring_setup'
            for actor in (alice,bob):
                if actor.register:
                    require((await call(actor,'POST','/v1/keyring',json=actor.keyring)).status_code==201,'keyring_registration_failed')
            passed('keyring_setup')
            report['stage']='upload_fixture'
            response=await call(alice,'POST','/v1/uploads',json={'plainSize':9,'chunkSize':8388608,'chunkCount':1})
            require(response.status_code==201,'upload_session_failed')
            session=response.json(); report['retained_test_sessions']=1
            payload,_,fek,cipher,oaep=fixture_payload([alice.signing,alice.encryption,bob.encryption],session['fileId'])
            url=session['chunks'][0]['url']; validate_storage_url(url,settings)
            await storage_cors(url,'PUT')
            upload_path='/v1/uploads/'+session['uploadId']+'/complete'
            bad={**payload,'signature':base64.b64encode(b'x'*384).decode()}
            require((await call(alice,'POST',upload_path,json=bad)).status_code==422,'signature_tamper_not_rejected')
            passed('signature_tamper_rejected')
            changed=bytes([cipher[0]^1])+cipher[1:]
            require((await network.put(url,content=changed,headers=session['chunks'][0]['headers'])).status_code==200,'r2_put_failed')
            require((await call(alice,'POST',upload_path,json=payload)).status_code==409,'cipher_tamper_not_rejected')
            passed('actual_r2_tamper_rejected')
            require((await network.put(url,content=cipher,headers=session['chunks'][0]['headers'])).status_code==200,'r2_corrected_put_failed')
            require((await call(alice,'POST',upload_path,json=payload)).status_code==200,'upload_complete_failed')
            require((await call(alice,'POST',upload_path,json=payload)).status_code==200,'duplicate_complete_failed')
            passed('actual_r2_upload_and_duplicate_complete')
            require((await network.put(url,content=changed,headers=session['chunks'][0]['headers'])).status_code==200,'staging_overwrite_request_failed')
            file_path='/v1/files/'+session['fileId']; report['stage']='share_download_revoke'
            for actor in (bob,charlie):
                require((await call(actor,'GET',file_path+'/download')).status_code==404,'unshared_download_not_denied')
            recipient=await network.post(settings.supabase_url.rstrip('/')+'/rest/v1/rpc/get_recipient_public_key',
                json={'p_user_id':bob.user_id},headers={'apikey':settings.supabase_anon_key.get_secret_value(),
                    'Authorization':'Bearer '+alice.token})
            require(recipient.status_code==200 and len(recipient.json())==1,'recipient_public_key_lookup_failed')
            public=recipient.json()[0]
            require(set(public)=={'user_id','encryption_public_key_jwk','key_version'}
                and public['user_id']==bob.user_id and public['key_version']=='v1'
                and public['encryption_public_key_jwk']==bob.keyring['encryptionPublicKeyJwk'],'recipient_public_key_mismatch')
            wrapped=public_rsa(public['encryption_public_key_jwk'],'RSA-OAEP-256').encrypt(fek,oaep)
            share={'recipientUserId':bob.user_id,'recipientKeyVersion':'v1','encryptedFek':base64.b64encode(wrapped).decode()}
            require((await call(alice,'POST',file_path+'/permissions',json=share)).status_code==201,'share_failed')
            require((await call(alice,'POST',file_path+'/permissions',json=share)).status_code==409,'duplicate_share_not_rejected')
            listed=await call(bob,'GET','/v1/files?limit=100')
            require(listed.status_code==200 and any(f['fileId']==session['fileId'] for f in listed.json()['files']),'bob_file_listing_failed')
            # Direct hosted RLS checks supplement the API's own authorization.
            for actor,visible in ((alice,True),(bob,True),(charlie,False)):
                rows=await network.get(settings.supabase_url.rstrip('/')+'/rest/v1/files',
                    params={'select':'id','id':'eq.'+session['fileId']},headers={'apikey':settings.supabase_anon_key.get_secret_value(),
                    'Authorization':'Bearer '+actor.token})
                require(rows.status_code==200 and bool(rows.json())==visible,'hosted_rls_visibility_failed')
            passed('hosted_rls_alice_bob_charlie')
            downloaded=await call(bob,'GET',file_path+'/download'); require(downloaded.status_code==200,'bob_download_failed')
            data=downloaded.json()
            require(data['signingPublicKeyJwk']==alice.keyring['signingPublicKeyJwk'],'signer_key_snapshot_mismatch')
            verify_completion(CompleteRequest(**{k:data[k] for k in payload}),data['signingPublicKeyJwk'])
            get_url=data['chunks'][0]['url']; validate_storage_url(get_url,settings)
            await storage_cors(get_url,'GET')
            response=await network.get(get_url); require(response.status_code==200,'r2_get_failed')
            require(hashlib.sha256(response.content).digest()==base64.b64decode(data['manifest']['chunks'][0]['cipherSha256']),'download_hash_failed')
            restored=bob.encryption.decrypt(base64.b64decode(data['encryptedFek']),oaep)
            file_id=data['manifest']['fileId']
            chunk_key=HKDF(algorithm=hashes.SHA256(),length=32,salt=file_id.encode(),info=b'trustbox:v2:chunk-aes-gcm').derive(restored)
            aad=canonical(['trustbox:file-chunk',2,file_id,0,9])
            require(AESGCM(chunk_key).decrypt(base64.b64decode(data['manifest']['chunks'][0]['iv']),response.content,aad)==b'test file','decryption_failed')
            passed('actual_r2_download_signature_hash_gcm')
            passed('completed_ciphertext_survives_staging_overwrite')
            require((await call(charlie,'GET',file_path+'/download')).status_code==404,'charlie_download_not_denied')
            require((await api.get('/v1/files',headers={'Authorization':'Bearer invalid-test-token'})).status_code==401,'invalid_jwt_not_denied')
            require((await call(alice,'DELETE',file_path+'/permissions/'+bob.user_id)).status_code==204,'revoke_failed')
            require((await call(bob,'GET',file_path+'/download')).status_code==404,'revoked_download_not_denied')
            rows=await network.get(settings.supabase_url.rstrip('/')+'/rest/v1/files',params={'select':'id','id':'eq.'+session['fileId']},
                headers={'apikey':settings.supabase_anon_key.get_secret_value(),'Authorization':'Bearer '+bob.token})
            require(rows.status_code==200 and rows.json()==[],'revoked_rls_not_denied')
            passed('revoke_blocks_new_urls_and_hosted_rls')
            if (await network.get(get_url)).status_code==200:
                passed('issued_url_survives_revoke_until_expiry')
            else:
                report['checks'].append({'name':'issued_url_survives_revoke_until_expiry',
                    'status':'not_verified','reason':'previous_url_expired_or_access_denied'})


async def run(args):
    settings=load_settings(args.env_file)
    report={'scope':args.scope,'mode':'live_http' if args.verify else 'read_only_preflight',
        'observed_at_utc':datetime.now(timezone.utc).isoformat(),'outcome':'blocked','checks':[],
        'preflight':await preflight(settings)}
    if args.verify:
        require(args.scope=='dedicated-test' and args.allow_test_writes and args.env_file is not None
            and settings.app_env=='test','dedicated_test_environment_and_explicit_write_opt_in_required')
        if report['preflight']['ready_for_live']:
            try:
                await verify_live(settings,args.api_base_url,report)
                report['outcome']='passed' if all(c['status']=='passed' for c in report['checks']) else 'partial'
                report['stage']='finished'
            except LiveFailure as exc:
                report['outcome']='failed'; report['reason']=str(exc)
            except Exception:
                report['outcome']='failed'
        # A blocked prerequisite never triggers login, setup or object writes.
    else: report['outcome']='ready' if report['preflight']['ready_for_live'] else 'blocked'
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file',type=Path)
    parser.add_argument('--scope',choices=['unknown','shared-development','dedicated-test'],default='unknown')
    parser.add_argument('--verify',action='store_true')
    parser.add_argument('--allow-test-writes',action='store_true')
    parser.add_argument('--api-base-url',default='http://127.0.0.1:8000')
    parser.add_argument('--output',type=Path)
    args=parser.parse_args(); logging.disable(logging.CRITICAL)
    try: report=asyncio.run(run(args))
    except Exception: report={'outcome':'blocked','reason':'invalid_configuration_or_test_environment_guard'}
    text=json.dumps(report,indent=2)+'\n'
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True); args.output.write_text(text,encoding='utf-8')
    print(text,end='')
    return 0 if report['outcome'] in {'ready','passed'} else 2


if __name__=='__main__': raise SystemExit(main())
