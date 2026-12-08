import io
import hashlib
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ClientError
from pydantic import SecretStr

from app.core.config import Settings, ConfigurationError
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.storage import R2Storage


def settings(**overrides):
    return Settings(_env_file=None, r2_endpoint="https://test.r2.cloudflarestorage.com",
        r2_bucket="test", r2_access_key_id=SecretStr("test-only"),
        r2_secret_access_key=SecretStr("test-only"), **overrides)


def test_real_sdk_signing_without_network():
    storage = R2Storage(settings())
    for key, upload in [("staging/test/0", True), ("sealed/test/0", False)]:
        url = storage.presign(key, upload=upload)
        query = parse_qs(urlsplit(url).query)
        assert query["X-Amz-Expires"] == ["120"]
        assert query["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
        assert ("content-type" in query["X-Amz-SignedHeaders"][0]) == upload
        assert urlsplit(url).scheme == "https"


@pytest.mark.parametrize("key,upload", [("sealed/x",True),("staging/x",False),("other/x",False)])
def test_url_namespace(key, upload):
    with pytest.raises(ApiError):
        R2Storage(settings()).presign(key, upload=upload)


@pytest.mark.parametrize("endpoint", ["http://test.r2.cloudflarestorage.com", "https://evil.example", "https://test.r2.cloudflarestorage.com/x", "https://test.r2.cloudflarestorage.com:bad"])
def test_remote_endpoint_rejected(endpoint):
    config = settings()
    config.r2_endpoint = endpoint
    with pytest.raises(ConfigurationError):
        R2Storage(config)


class Objects:
    def __init__(self, data=b"ciphertext"):
        self.objects = {"staging/test/0": data}
        self.calls = []

    def head_object(self, Bucket, Key):
        if Key not in self.objects:
            raise ClientError({"Error": {"Code": "404"}}, "HeadObject")
        return {"ContentLength": len(self.objects[Key]), "ETag": '"etag"'}

    def copy_object(self, **kwargs):
        self.calls.append(kwargs)
        self.objects[kwargs["Key"]] = self.objects[kwargs["CopySource"]["Key"]]
        # Simulate a client replacing staging after the snapshot was copied.
        self.objects[kwargs["CopySource"]["Key"]] = b"changed"

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Key])}


def test_seal_hashes_snapshot_and_conditions_copy():
    client = Objects()
    R2Storage(settings(), client).seal("staging/test/0", "sealed/test/0", 10, hashlib.sha256(b"ciphertext").digest())
    assert client.objects["sealed/test/0"] == b"ciphertext"
    assert client.calls[0]["CopySourceIfMatch"] == '"etag"'


@pytest.mark.parametrize("size,digest", [(9,hashlib.sha256(b"ciphertext").digest()),(10,b"x"*32)])
def test_seal_rejects_size_or_digest(size,digest):
    with pytest.raises(ApiError) as exc:
        R2Storage(settings(), Objects()).seal("staging/test/0", "sealed/test/0", size,digest)
    assert exc.value.code == ErrorCode.CONFLICT


def test_missing_object_is_not_completion():
    with pytest.raises(ApiError):
        R2Storage(settings(), Objects()).head("missing")


def test_staging_replacement_during_copy_conflicts():
    client=Objects()
    def copy(**kwargs):
        raise ClientError({"Error":{"Code":"PreconditionFailed"}},"CopyObject")
    client.copy_object=copy
    with pytest.raises(ApiError) as exc:
        R2Storage(settings(),client).seal("staging/test/0","sealed/test/0",10,hashlib.sha256(b"ciphertext").digest())
    assert exc.value.code == ErrorCode.CONFLICT


def test_cleanup_storage_uses_scoped_pagination_and_explicit_deletes():
    from botocore.stub import Stubber
    storage=R2Storage(settings())
    with Stubber(storage.client) as stub:
        stub.add_response("list_objects_v2",{"IsTruncated":True,"NextContinuationToken":"next",
            "Contents":[{"Key":"staging/test/0"}]},{"Bucket":"test","Prefix":"staging/test/"})
        stub.add_response("list_objects_v2",{"IsTruncated":False,"Contents":[{"Key":"staging/test/1"}]},
            {"Bucket":"test","Prefix":"staging/test/","ContinuationToken":"next"})
        assert list(storage.list_keys("staging/test/")) == ["staging/test/0","staging/test/1"]
        stub.add_response("delete_objects",{}, {"Bucket":"test","Delete":{"Objects":[{"Key":"staging/test/0"}],"Quiet":True}})
        storage.delete_keys(["staging/test/0"])
        stub.assert_no_pending_responses()


def test_partial_object_delete_failure_is_not_success():
    from botocore.stub import Stubber
    storage=R2Storage(settings())
    with Stubber(storage.client) as stub:
        stub.add_response("delete_objects",{"Errors":[{"Key":"staging/test/0","Code":"AccessDenied"}]})
        with pytest.raises(ApiError) as exc: storage.delete_keys(["staging/test/0"])
    assert exc.value.code == ErrorCode.UPSTREAM_UNAVAILABLE
