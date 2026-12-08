import asyncio
import base64
import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from app.core.config import Settings

SPEC=importlib.util.spec_from_file_location('trustbox_live_backend',Path(__file__).resolve().parents[1]/'share/live_backend.py')
live=importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name]=live
SPEC.loader.exec_module(live)


def config(**overrides):
    return Settings(_env_file=None,**{'app_env':'test','auth_mode':'jwks',
        'supabase_url':'https://test.invalid','supabase_anon_key':'synthetic-public',**overrides})


def test_preflight_is_get_only_and_never_exports_secrets():
    seen=[]
    def respond(request):
        seen.append(request.method)
        if 'signing_public_key' in request.url.query.decode() or 'completion_fingerprint' in request.url.query.decode():
            return httpx.Response(400,json={'code':'42703','message':'synthetic-private-marker'})
        return httpx.Response(200,json={})
    result=asyncio.run(live.preflight(config(),transport=httpx.MockTransport(respond)))
    assert seen == ['GET']*4
    assert result['ready_for_live'] is False
    assert result['checks']['file_snapshot_column']['code']=='42703'
    assert 'synthetic-private-marker' not in json.dumps(result)
    assert 'synthetic-public' not in json.dumps(result)


def test_preflight_network_failure_is_redacted():
    def fail(request): raise httpx.ConnectError('synthetic-secret-marker',request=request)
    result=asyncio.run(live.preflight(config(),transport=httpx.MockTransport(fail)))
    assert result['ready_for_live'] is False
    assert all(item=={'unavailable':True} for item in result['checks'].values())
    assert 'synthetic-secret-marker' not in json.dumps(result)


def test_fully_configured_preflight_uses_only_read_operations():
    config_=config(supabase_service_role_key='synthetic-server-key',cors_origins=['https://frontend.invalid'],
        r2_endpoint='https://test.r2.cloudflarestorage.com',r2_bucket='bucket',
        r2_access_key_id='synthetic-id',r2_secret_access_key='synthetic-secret')
    def respond(request):
        assert request.method=='GET'
        return httpx.Response(200,json={'external':{'email':True},'paths':{'/rpc/'+name:{} for name in live.SERVER_RPCS}})
    calls=[]
    class Storage:
        bucket='bucket'
        client=SimpleNamespace(head_bucket=lambda **kwargs:calls.append(kwargs))
    result=asyncio.run(live.preflight(config_,transport=httpx.MockTransport(respond),storage_factory=lambda s:Storage()))
    assert result['ready_for_live'] is True and calls==[{'Bucket':'bucket'}]
    assert 'v2_empty_file_database_rule' in result['not_verified']
    assert 'hosted_rls_and_real_user_workflow' in result['not_verified']
    assert 'api_and_storage_cors_or_deployment_protection' in result['not_verified']
    assert 'synthetic-server-key' not in json.dumps(result)


@pytest.mark.parametrize('scope,optin,explicit,env',[('shared-development',True,True,'test'),
    ('dedicated-test',False,True,'test'),('dedicated-test',True,False,'test'),('dedicated-test',True,True,'production')])
def test_live_write_guards(scope,optin,explicit,env,monkeypatch):
    async def ready(settings): return {'ready_for_live':True}
    monkeypatch.setattr(live,'preflight',ready)
    monkeypatch.setattr(live,'verify_live',lambda *args:pytest.fail('Writes invoked without all guards'))
    monkeypatch.setattr(live,'load_settings',lambda path:config(app_env=env))
    args=SimpleNamespace(env_file=Path('synthetic.env') if explicit else None,verify=True,
        scope=scope,allow_test_writes=optin,api_base_url='http://localhost:8000')
    with pytest.raises(live.LiveFailure): asyncio.run(live.run(args))


@pytest.mark.parametrize('url',['https://evil.invalid/bucket/0','http://test.r2.cloudflarestorage.com/bucket/0',
    'https://test.r2.cloudflarestorage.com/other/0'])
def test_storage_url_is_bound_to_configured_bucket(url):
    with pytest.raises(live.LiveFailure): live.validate_storage_url(url,SimpleNamespace(
        r2_endpoint='https://test.r2.cloudflarestorage.com',r2_bucket='bucket'))


def test_actor_repr_contains_no_identity_or_token():
    actor=live.Actor('synthetic-token','synthetic-user')
    assert 'synthetic' not in repr(actor)


def test_reference_keyring_can_be_reused_without_replacement():
    ring,encryption,signing=live.bundle_keys('synthetic-password')
    existing={**ring,'userId':str(uuid4())}
    recovered,enc,sig=live.bundle_keys('synthetic-password',existing)
    assert recovered is existing
    assert enc.public_key().public_numbers()==encryption.public_key().public_numbers()
    assert sig.public_key().public_numbers()==signing.public_key().public_numbers()
    with pytest.raises(Exception): live.bundle_keys('wrong-password',existing)


@pytest.mark.parametrize('failure',[False,True])
def test_blocked_readiness_or_network_error_never_becomes_live_success(monkeypatch,failure):
    async def preflight(settings): return {'ready_for_live':failure}
    async def verify(settings,url,report):
        report['stage']='synthetic_request'
        raise httpx.ConnectError('synthetic-secret-marker')
    monkeypatch.setattr(live,'preflight',preflight)
    monkeypatch.setattr(live,'verify_live',verify if failure else lambda *args:pytest.fail('Login invoked while blocked'))
    monkeypatch.setattr(live,'load_settings',lambda path:config())
    args=SimpleNamespace(env_file=Path('synthetic.env'),verify=True,scope='dedicated-test',
        allow_test_writes=True,api_base_url='http://localhost:8000')
    result=asyncio.run(live.run(args))
    assert result['outcome']==('failed' if failure else 'blocked')
    assert 'synthetic-secret-marker' not in json.dumps(result)


@pytest.mark.parametrize('old_url_status',[200,403])
def test_complete_live_runner_control_flow_with_synthetic_http(monkeypatch,old_url_status):
    # Tool self-test only. This does NOT constitute hosted integration evidence.
    ids={name:str(uuid4()) for name in ['Alice','Bob','Charlie']}
    file,upload=str(uuid4()),str(uuid4())
    state={'rings':{},'ready':False,'shared':False,'staging':None}
    endpoint='https://test.r2.cloudflarestorage.com/bucket/'
    calls=[]
    def respond(request):
        calls.append((request.method,request.url.host))
        path=request.url.path; token=request.headers.get('Authorization','').removeprefix('Bearer ')
        if request.url.host=='test.r2.cloudflarestorage.com':
            assert 'Authorization' not in request.headers and 'apikey' not in request.headers
            if request.method=='OPTIONS': return httpx.Response(200,headers={
                'access-control-allow-origin':'https://frontend.invalid','access-control-allow-methods':'GET, PUT'})
            if request.method=='PUT': state['staging']=request.content; return httpx.Response(200)
            return httpx.Response(old_url_status if not state['shared'] else 200,content=state['sealed'])
        if path=='/auth/v1/token':
            return httpx.Response(200,json={'access_token':json.loads(request.content)['email']})
        if path=='/rest/v1/rpc/get_recipient_public_key':
            return httpx.Response(200,json=[{'user_id':ids['Bob'],'key_version':'v1',
                'encryption_public_key_jwk':state['rings']['Bob']['encryptionPublicKeyJwk']}])
        if path=='/health': return httpx.Response(200,json={'status':'ok'})
        if request.method=='OPTIONS': return httpx.Response(200,headers={'access-control-allow-origin':'https://frontend.invalid'})
        if token=='invalid-test-token': return httpx.Response(401)
        if path=='/rest/v1/files':
            visible=state['ready'] and (token=='Alice' or token=='Bob' and state['shared'])
            return httpx.Response(200,json=[{'id':file}] if visible else [])
        if path=='/v1/keyring/me': return httpx.Response(404)
        if path=='/v1/keyring': state['rings'][token]=json.loads(request.content); return httpx.Response(201)
        if path=='/v1/uploads': return httpx.Response(201,json={'fileId':file,'uploadId':upload,
            'chunks':[{'url':endpoint+'staging/0','headers':{'Content-Type':'application/octet-stream'}}]})
        if path.endswith('/complete'):
            data=json.loads(request.content)
            if data['signature']==base64.b64encode(b'x'*384).decode(): return httpx.Response(422)
            if not state['ready']:
                import hashlib
                if hashlib.sha256(state['staging']).digest()!=base64.b64decode(data['manifest']['chunks'][0]['cipherSha256']): return httpx.Response(409)
                state.update(ready=True,payload=data,sealed=state['staging'])
            return httpx.Response(200,json={'fileId':file,'status':'ready'})
        if path.endswith('/permissions'):
            if state['shared']: return httpx.Response(409)
            state.update(shared=True,share=json.loads(request.content)); return httpx.Response(201)
        if request.method=='DELETE': state['shared']=False; return httpx.Response(204)
        if path=='/v1/files': return httpx.Response(200,json={'files':[{'fileId':file}]})
        if path.endswith('/download'):
            if token=='Charlie' or token=='Bob' and not state['shared']: return httpx.Response(404)
            data={**state['payload'],'encryptedFek':state['share']['encryptedFek'],
                'signingPublicKeyJwk':state['rings']['Alice']['signingPublicKeyJwk'],
                'chunks':[{'url':endpoint+'sealed/0'}]}
            return httpx.Response(200,json=data)
        raise AssertionError('Unexpected synthetic request')
    original=httpx.AsyncClient
    monkeypatch.setattr(live.httpx,'AsyncClient',lambda *a,**kw:original(*a,**kw,transport=httpx.MockTransport(respond)))
    class Verifier:
        def __init__(self,settings): pass
        async def verify(self,token): return ids[token]
    monkeypatch.setattr(live,'JwksVerifier',Verifier)
    answers=iter(['Alice','pw-a','Bob','pw-b','Charlie','pw-c'])
    monkeypatch.setattr(live.getpass,'getpass',lambda prompt:next(answers))
    settings=config(cors_origins=['https://frontend.invalid'],r2_endpoint='https://test.r2.cloudflarestorage.com',r2_bucket='bucket')
    report={'checks':[]}
    asyncio.run(live.verify_live(settings,'http://localhost:8000',report))
    assert report['checks'][-1]['name']=='issued_url_survives_revoke_until_expiry'
    assert report['checks'][-1]['status']==('passed' if old_url_status==200 else 'not_verified')
    assert state['ready'] and not state['shared'] and state['staging']!=state['sealed']


def test_partial_live_checks_are_not_reported_as_complete(monkeypatch):
    async def ready(settings): return {'ready_for_live':True}
    async def partial(settings,url,report): report['checks'].append({'name':'synthetic_check','status':'not_verified'})
    monkeypatch.setattr(live,'preflight',ready)
    monkeypatch.setattr(live,'verify_live',partial)
    monkeypatch.setattr(live,'load_settings',lambda path:config())
    args=SimpleNamespace(env_file=Path('synthetic.env'),verify=True,scope='dedicated-test',
        allow_test_writes=True,api_base_url='http://localhost:8000')
    assert asyncio.run(live.run(args))['outcome']=='partial'


def test_explicit_test_file_cannot_inherit_shared_project_values(monkeypatch,tmp_path):
    monkeypatch.setenv('SUPABASE_URL','https://shared.invalid')
    monkeypatch.setenv('SUPABASE_SERVICE_ROLE_KEY','synthetic-shared-secret')
    monkeypatch.setenv('R2_BUCKET','shared-bucket')
    path=tmp_path/'test.env'
    path.write_text('APP_ENV=test\nAUTH_MODE=jwks\nSUPABASE_URL=https://dedicated.invalid\n'
        'SUPABASE_ANON_KEY=synthetic-public\nCORS_ORIGINS=["https://frontend.invalid"]\n')
    result=live.load_settings(path)
    assert result.supabase_url=='https://dedicated.invalid'
    assert result.supabase_service_role_key is None and result.r2_bucket is None
    assert result.cors_origins==['https://frontend.invalid']


def test_explicit_test_file_does_not_expand_host_variables(monkeypatch,tmp_path):
    monkeypatch.setenv('TRUSTBOX_SYNTHETIC_BUCKET','shared-bucket')
    path=tmp_path/'test.env'
    path.write_text('R2_BUCKET=${TRUSTBOX_SYNTHETIC_BUCKET}\n')
    assert live.load_settings(path).r2_bucket=='${TRUSTBOX_SYNTHETIC_BUCKET}'
