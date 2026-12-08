import asyncio
import copy
from uuid import uuid4

import httpx
import pytest

from app.cleanup import cleanup_objects, run_cleanup
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.supabase import server_rpc, finalize_verified_upload
from app.core.config import Settings


@pytest.fixture
def plan():
    upload, file = str(uuid4()),str(uuid4())
    sealed = f"sealed/{file}/"
    return {"uploadId":upload,"fileId":file,"stagingPrefix":f"staging/{upload}/",
        "sealedPrefix":sealed,"keepKeys":[sealed+"winner/0"]}


class Storage:
    def __init__(self,plan):
        self.keys = {plan["stagingPrefix"]+"0",plan["sealedPrefix"]+"loser/0",*plan["keepKeys"]}
        self.deletions = []
    def list_keys(self,prefix):
        return sorted(k for k in self.keys if k.startswith(prefix))
    def delete_keys(self,keys):
        self.deletions.extend(keys)
        self.keys.difference_update(keys)


def test_dry_run_does_not_delete(plan):
    storage = Storage(plan)
    assert cleanup_objects(storage,plan) == 2
    assert len(storage.keys) == 3 and not storage.deletions


def test_cleanup_preserves_committed_ciphertext_and_is_repeatable(plan):
    storage=Storage(plan)
    assert cleanup_objects(storage,plan,apply=True) == 2
    assert storage.keys == set(plan["keepKeys"])
    assert cleanup_objects(storage,plan,apply=True) == 0


@pytest.mark.parametrize("field,value",[("stagingPrefix","staging/another/"),
    ("sealedPrefix","sealed/another/"),("keepKeys",["sealed/another/0"]),("keepKeys",None)])
def test_invalid_cleanup_plan_never_deletes(plan,field,value):
    storage=Storage(plan)
    plan[field]=value
    with pytest.raises(ApiError): cleanup_objects(storage,plan,apply=True)
    assert not storage.deletions


def test_cleanup_batches_are_bounded(plan):
    storage=Storage(plan)
    storage.keys.update(plan["stagingPrefix"]+str(i) for i in range(2500))
    sizes=[]
    original=storage.delete_keys
    def delete(keys):
        sizes.append(len(keys)); original(keys)
    storage.delete_keys=delete
    assert cleanup_objects(storage,plan,apply=True) == 2501
    assert sizes == [1000,1000,501]
    assert storage.keys == set(plan["keepKeys"])


def test_paginated_cleanup_claims_before_deleting(plan):
    storage=Storage(plan)
    calls=[]
    async def rpc(settings,name,payload):
        calls.append((name,payload))
        if name == "list_upload_cleanup_candidates":
            return [] if payload["p_after"] else [{"upload_id":plan["uploadId"]}]
        assert payload["p_apply"] is True
        return plan
    result=asyncio.run(run_cleanup(None,storage,apply=True,limit=1,rpc=rpc))
    assert result == {"scanned":1,"eligible":1,"objects":2,"errors":0}
    assert len(calls) == 3
    assert calls[-1][1]["p_after"] == plan["uploadId"]


def test_database_failure_leaves_all_objects(plan):
    storage=Storage(plan)
    async def rpc(settings,name,payload):
        if name == "list_upload_cleanup_candidates": return [{"upload_id":plan["uploadId"]}]
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
    result=asyncio.run(run_cleanup(None,storage,apply=True,rpc=rpc))
    assert result["errors"] == 1 and not storage.deletions


def test_repeated_candidate_page_is_rejected(plan):
    storage=Storage(plan)
    async def rpc(settings,name,payload):
        return [{"upload_id":plan["uploadId"]}] if name == "list_upload_cleanup_candidates" else None
    with pytest.raises(ApiError): asyncio.run(run_cleanup(None,storage,limit=1,rpc=rpc))
    assert not storage.deletions


def test_server_capability_allowlist():
    with pytest.raises(ValueError): asyncio.run(server_rpc(None,"arbitrary_table",{}))


def test_missing_server_key_does_not_issue_request():
    settings=Settings(_env_file=None)
    with pytest.raises(ApiError): asyncio.run(server_rpc(settings,"claim_upload_cleanup",{}))


@pytest.mark.parametrize("outcome",["success","timeout","wrongFile","wrongState","redirect","conflict"])
def test_completion_capability_is_fixed_and_redacted(outcome):
    file=str(uuid4())
    settings=Settings(_env_file=None,supabase_url="https://test.invalid",supabase_anon_key="test-public",
        supabase_service_role_key="test-private-marker")
    payload={"p_payload":{"manifest":{"fileId":file}}}
    def respond(request):
        assert request.url.path == "/rest/v1/rpc/finalize_verified_upload"
        assert request.headers["Authorization"] == "Bearer test-private-marker"
        if outcome == "timeout": raise httpx.ReadTimeout("private-marker",request=request)
        if outcome == "redirect": return httpx.Response(302,headers={"Location":"https://untrusted.invalid"})
        if outcome == "conflict": return httpx.Response(409,json={})
        return httpx.Response(200,json={"fileId":str(uuid4()) if outcome=="wrongFile" else file,
            "status":"uploading" if outcome=="wrongState" else "ready"})
    call=finalize_verified_upload(settings,payload,transport=httpx.MockTransport(respond))
    if outcome == "success":
        assert asyncio.run(call) == {"fileId":file,"status":"ready"}
    else:
        with pytest.raises(ApiError) as exc: asyncio.run(call)
        assert "private-marker" not in str(exc.value)
