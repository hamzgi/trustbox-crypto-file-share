"""Explicit maintenance command, dry-run by default. Not a public API.

python -m app.cleanup --limit 100
python -m app.cleanup --limit 100 --apply
Run against an authorized test deployment first. Logs contain counts only.
"""
import argparse
import asyncio
from uuid import UUID

from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.core.errors import ApiError, ErrorCode
from app.infrastructure.storage import get_storage
from app.infrastructure.supabase import server_rpc


def cleanup_objects(storage, plan, *, apply=False):
    """Ready references are immutable. Never guess retention by object age alone."""
    try:
        upload_id, file_id = str(UUID(plan["uploadId"])), str(UUID(plan["fileId"]))
        staging, sealed = f"staging/{upload_id}/", f"sealed/{file_id}/"
        if plan["stagingPrefix"] != staging or plan["sealedPrefix"] != sealed:
            raise ValueError()
        keep = plan["keepKeys"]
        if not isinstance(keep, list) or any(not isinstance(k,str) or not k.startswith(sealed) for k in keep):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
    keep = set(keep)
    count, batch = 0, []
    for prefix in (staging,sealed):
        for key in storage.list_keys(prefix):
            if not key.startswith(prefix):
                raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
            if key in keep:
                continue
            count += 1
            if apply:
                batch.append(key)
                if len(batch) == 1000:
                    storage.delete_keys(batch)
                    batch = []
    if apply and batch:
        storage.delete_keys(batch)
    return count


async def run_cleanup(settings, storage, *, apply=False, limit=100, after=None, rpc=server_rpc):
    if not 1 <= limit <= 1000:
        raise ValueError("Cleanup limit must be between 1 and 1000")
    cursor = str(UUID(str(after))) if after else None
    totals = {"scanned":0,"eligible":0,"objects":0,"errors":0}
    while True:
        rows = await rpc(settings,"list_upload_cleanup_candidates",{"p_after":cursor,"p_limit":limit})
        if not isinstance(rows,list) or len(rows) > limit:
            raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
        for row in rows:
            try:
                upload_id = str(UUID(row["upload_id"]))
                if cursor is not None and upload_id <= cursor:
                    raise ValueError()
            except (ValueError, KeyError, TypeError):
                raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE) from None
            cursor = upload_id
            totals["scanned"] += 1
            try:
                plan = await rpc(settings,"claim_upload_cleanup",{"p_upload_id":upload_id,"p_apply":apply})
                if plan is not None:
                    if plan.get("uploadId") != upload_id:
                        raise ApiError(ErrorCode.UPSTREAM_UNAVAILABLE)
                    totals["objects"] += await run_in_threadpool(cleanup_objects,storage,plan,apply=apply)
                    totals["eligible"] += 1
            except (ApiError, ValueError, KeyError, TypeError, AttributeError):
                totals["errors"] += 1
        if len(rows) < limit:
            return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true",help="Expire eligible sessions and delete only unreferenced objects")
    parser.add_argument("--limit",type=int,default=100,help="Sessions per page (1-1000); all pages are processed")
    parser.add_argument("--after",type=UUID,help="Upload UUID cursor for the next batch")
    args = parser.parse_args()
    try:
        counts = asyncio.run(run_cleanup(get_settings(),get_storage(),apply=args.apply,limit=args.limit,after=args.after))
        print("Cleanup", "apply" if args.apply else "dry-run", counts)
        return 1 if counts["errors"] else 0
    except Exception:
        print("Cleanup unavailable: check server configuration, migrations and service permissions")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
