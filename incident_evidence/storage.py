"""The only place boto3 clients are built, and the Object Lock write helpers.

Every client:
- talks to B2's S3-compatible API at https://s3.<region>.backblazeb2.com;
- sends the user agent USER_AGENT_EXTRA;
- sets request_checksum_calculation and response_checksum_validation to "when_required";
- refuses, before anything is sent, a request carrying the governance bypass header, an
  unconfirmed COMPLIANCE lock, or Object Lock headers without Content-MD5 (B2 drops a
  PutObject with Object Lock headers and no Content-MD5 when checksums are "when_required").
"""
import base64
import functools
import hashlib
import tempfile

import boto3
import botocore.config

from .errors import SafetyRefusal, error_code, translate

USER_AGENT_EXTRA = "b2ai-object-lock-incident-evidence"
BYPASS_HEADER = "x-amz-bypass-governance-retention"
LOCK_HEADERS = ("x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date",
                "x-amz-object-lock-legal-hold")
SPOOL_LIMIT = 64 * 1024 * 1024
MAX_SINGLE_PUT = 5 * 1024 ** 3


def client_config():
    return botocore.config.Config(
        user_agent_extra=USER_AGENT_EXTRA,
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
        retries={"max_attempts": 4, "mode": "standard"},
        connect_timeout=10,
        read_timeout=60,
    )


def safety_check(request, allow_compliance=False, **_):
    """botocore before-send hook: refuse unsafe Object Lock requests before they leave."""
    headers = {k.lower(): (v.decode() if isinstance(v, bytes) else str(v))
               for k, v in request.headers.items()}
    if BYPASS_HEADER in headers:
        raise SafetyRefusal("this CLI never bypasses governance retention; the request was "
                            "not sent")
    body = request.body if isinstance(request.body, (bytes, bytearray)) else b""
    compliance = headers.get("x-amz-object-lock-mode", "").upper() == "COMPLIANCE" or (
        "retention" in request.url and b"COMPLIANCE" in body)
    if compliance and not allow_compliance:
        raise SafetyRefusal("COMPLIANCE mode cannot be shortened or removed by anyone; pass "
                            "--mode compliance --confirm-compliance to use it")
    if any(h in headers for h in LOCK_HEADERS) and request.method == "PUT" \
            and "content-md5" not in headers:
        raise SafetyRefusal("a PutObject with Object Lock headers needs Content-MD5 on B2; "
                            "the request was not sent")


def make_client(region, key_id, key, allow_compliance=False):
    client = boto3.client(
        "s3",
        endpoint_url="https://s3.%s.backblazeb2.com" % region,
        region_name=region,
        aws_access_key_id=key_id,
        aws_secret_access_key=key,
        config=client_config().merge(botocore.config.Config(user_agent_extra=USER_AGENT_EXTRA)),
    )
    client.meta.events.register("before-send.s3",
                                functools.partial(safety_check, allow_compliance=allow_compliance))
    return client


def evidence_client(cfg, allow_compliance=False):
    return make_client(cfg.region, cfg.key_id, cfg.key, allow_compliance)


def log_client(cfg):
    """Reads the log bucket with the optional log key, falling back to the main key."""
    if cfg.log_key_id:
        return make_client(cfg.region, cfg.log_key_id, cfg.log_key)
    return make_client(cfg.region, cfg.key_id, cfg.key)


def md5_b64(data):
    return base64.b64encode(hashlib.md5(data).digest()).decode()


def lock_args(mode=None, retain_until=None, legal_hold=False):
    args = {}
    if retain_until is not None:
        args["ObjectLockMode"] = mode.upper()
        args["ObjectLockRetainUntilDate"] = retain_until
    if legal_hold:
        args["ObjectLockLegalHoldStatus"] = "ON"
    return args


def put_bytes(client, bucket, key, data, content_type="application/octet-stream",
              metadata=None, mode=None, retain_until=None, legal_hold=False):
    """PutObject (locked when mode/retain_until or legal_hold is given). Returns version id."""
    args = dict(Bucket=bucket, Key=key, Body=data, ContentType=content_type,
                ContentMD5=md5_b64(data), Metadata=metadata or {})
    args.update(lock_args(mode, retain_until, legal_hold))
    try:
        resp = client.put_object(**args)
    except Exception as e:
        raise translate(e, "upload %s" % key) from None
    return resp.get("VersionId")


def download_spooled(client, bucket, key, version_id=None):
    """GetObject into a spooled temp file.

    Returns (file, size, sha256 hex, md5 b64, content type, version id)."""
    args = {"Bucket": bucket, "Key": key}
    if version_id:
        args["VersionId"] = version_id
    try:
        resp = client.get_object(**args)
        sha, md5 = hashlib.sha256(), hashlib.md5()
        spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_LIMIT)
        size = 0
        for chunk in resp["Body"].iter_chunks(1024 * 1024):
            sha.update(chunk)
            md5.update(chunk)
            spool.write(chunk)
            size += len(chunk)
    except Exception as e:
        raise translate(e, "download %s" % key) from None
    spool.seek(0)
    return (spool, size, sha.hexdigest(), base64.b64encode(md5.digest()).decode(),
            resp.get("ContentType") or "application/octet-stream", resp.get("VersionId"))


def put_spooled(client, bucket, key, spool, size, md5, content_type, metadata,
                mode=None, retain_until=None, legal_hold=False):
    if size > MAX_SINGLE_PUT:
        raise SafetyRefusal("%s is over 5 GB, the single-PUT limit this sample supports" % key)
    args = dict(Bucket=bucket, Key=key, Body=spool, ContentLength=size, ContentMD5=md5,
                ContentType=content_type, Metadata=metadata)
    args.update(lock_args(mode, retain_until, legal_hold))
    try:
        resp = client.put_object(**args)
    except Exception as e:
        raise translate(e, "upload %s" % key) from None
    return resp.get("VersionId")


def list_objects(client, bucket, prefix, start_after=None):
    """Every object under prefix (ListObjectsV2, paginated): dicts with Key, Size, LastModified."""
    args = {"Bucket": bucket, "Prefix": prefix}
    if start_after:
        args["StartAfter"] = start_after
    out = []
    try:
        for page in client.get_paginator("list_objects_v2").paginate(**args):
            out.extend(page.get("Contents", []))
    except Exception as e:
        raise translate(e, "list %s" % (prefix or "/")) from None
    return out


def list_versions(client, bucket, key):
    """All versions of exactly this key (oldest first)."""
    out = []
    try:
        for page in client.get_paginator("list_object_versions").paginate(Bucket=bucket,
                                                                          Prefix=key):
            out.extend(v for v in page.get("Versions", []) if v["Key"] == key)
    except Exception as e:
        raise translate(e, "list versions of %s" % key) from None
    return sorted(out, key=lambda v: v["LastModified"])


def list_prefix_versions(client, bucket, prefix):
    out = []
    try:
        for page in client.get_paginator("list_object_versions").paginate(Bucket=bucket,
                                                                          Prefix=prefix):
            out.extend(page.get("Versions", []))
    except Exception as e:
        raise translate(e, "list versions under %s" % prefix) from None
    return out


# Error codes B2 / S3 return when a version simply has no retention or no legal hold
# (B2 answers ObjectLockConfigurationNotFoundError), or when the version is gone.
NO_LOCK_CODES = frozenset({"ObjectLockConfigurationNotFoundError",
                           "NoSuchObjectLockConfiguration", "InvalidRequest",
                           "NoSuchKey", "NoSuchVersion", "404", "NotFound"})


def read_legal_hold(client, bucket, key, version_id):
    """'ON' or 'OFF' for one version; a version without a hold reads as 'OFF'."""
    try:
        r = client.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version_id)
    except Exception as e:
        if error_code(e) in NO_LOCK_CODES:
            return "OFF"
        raise translate(e, "read legal hold of %s" % key) from None
    return r.get("LegalHold", {}).get("Status") or "OFF"


def read_retention(client, bucket, key, version_id):
    """(mode, retain_until) for one version; (None, None) when it has no retention."""
    try:
        r = client.get_object_retention(Bucket=bucket, Key=key, VersionId=version_id)
    except Exception as e:
        if error_code(e) in NO_LOCK_CODES:
            return None, None
        raise translate(e, "read retention of %s" % key) from None
    ret = r.get("Retention", {})
    return ret.get("Mode"), ret.get("RetainUntilDate")
