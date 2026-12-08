"""Private R2 only. Callers must authorize before requesting any signed URL."""
import hashlib
from functools import lru_cache

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import get_settings
from app.core.errors import ApiError, ErrorCode


class R2Storage:
    def __init__(self, settings, client=None):
        settings.require_storage()
        self.bucket, self.ttl = settings.r2_bucket, settings.r2_url_ttl_seconds
        self.client = client or boto3.client(
            "s3", endpoint_url=settings.r2_endpoint, region_name="auto",
            aws_access_key_id=settings.r2_access_key_id.get_secret_value(),
            aws_secret_access_key=settings.r2_secret_access_key.get_secret_value(),
            config=Config(signature_version="s3v4", connect_timeout=5,
                          read_timeout=20, retries={"max_attempts": 2},
                          s3={"addressing_style": "path"}),
        )

    def presign(self, key: str, *, upload=False):
        if not key.startswith("staging/" if upload else "sealed/"):
            raise ApiError(ErrorCode.CONFLICT)
        params = {"Bucket": self.bucket, "Key": key}
        if upload:
            params["ContentType"] = "application/octet-stream"
        try:
            return self.client.generate_presigned_url(
                "put_object" if upload else "get_object", Params=params,
                ExpiresIn=self.ttl, HttpMethod="PUT" if upload else "GET")
        except (BotoCoreError, ClientError):
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None

    def head(self, key):
        try:
            return self.client.head_object(Bucket=self.bucket, Key=key)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"404", "NoSuchKey", "NotFound"}:
                raise ApiError(ErrorCode.CONFLICT) from None
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
        except BotoCoreError:
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None

    def seal(self, source, target, size, digest):
        """Copy to an unexposed final key, then hash that snapshot (not staging)."""
        try:
            head = self.head(source)
            if head["ContentLength"] != size:
                raise ApiError(ErrorCode.CONFLICT)
            self.client.copy_object(Bucket=self.bucket, Key=target,
                CopySource={"Bucket": self.bucket, "Key": source},
                CopySourceIfMatch=head["ETag"])
            obj = self.client.get_object(Bucket=self.bucket, Key=target)
            body = obj["Body"]
            actual, total = hashlib.sha256(), 0
            try:
                while block := body.read(1024 * 1024):
                    total += len(block)
                    if total > size:
                        raise ApiError(ErrorCode.CONFLICT)
                    actual.update(block)
            finally:
                body.close()
            if total != size or actual.digest() != digest:
                raise ApiError(ErrorCode.CONFLICT)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"PreconditionFailed", "412"}:
                raise ApiError(ErrorCode.CONFLICT) from None
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
        except BotoCoreError:
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None

    def list_keys(self, prefix):
        """Maintenance only; never exposes bucket listings to user endpoints."""
        if not prefix.startswith(("staging/", "sealed/")) or not prefix.endswith("/"):
            raise ValueError("Invalid cleanup prefix")
        try:
            pages = self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix)
            for page in pages:
                for entry in page.get("Contents", []):
                    key = entry["Key"]
                    if not key.startswith(prefix):
                        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
                    yield key
        except (BotoCoreError, ClientError, KeyError, TypeError):
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None

    def delete_keys(self, keys):
        """Delete only explicit keys from an authorized cleanup plan."""
        if not keys:
            return
        if len(keys) > 1000 or any(not key.startswith(("staging/", "sealed/")) for key in keys):
            raise ValueError("Invalid cleanup keys")
        try:
            result = self.client.delete_objects(Bucket=self.bucket,
                Delete={"Objects": [{"Key": key} for key in keys], "Quiet": True})
            if result.get("Errors"):
                raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
        except (BotoCoreError, ClientError):
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None


@lru_cache
def get_storage():
    return R2Storage(get_settings())
