"""A small in-memory stand-in for a versioned Object Lock bucket, answering like B2.

B2 answers GetObjectLegalHold / GetObjectRetention on a version that has no hold or no
retention with the error code ObjectLockConfigurationNotFoundError; this fake does too.
"""
import hashlib
import io
import itertools
from datetime import datetime, timezone

import botocore.exceptions

_ids = itertools.count(1)


def _err(code, op):
    return botocore.exceptions.ClientError({"Error": {"Code": code, "Message": code}}, op)


class _Body(io.BytesIO):
    def iter_chunks(self, size):
        while True:
            b = self.read(size)
            if not b:
                return
            yield b


class _Pager:
    def __init__(self, fn):
        self.fn = fn

    def paginate(self, **kw):
        yield self.fn(**kw)


class FakeS3:
    def __init__(self):
        self.versions = {}  # key -> list of dicts (oldest first)

    def _find(self, key, vid, op):
        for v in self.versions.get(key, []):
            if v["VersionId"] == vid:
                return v
        raise _err("NoSuchVersion", op)

    def _latest(self, key, op):
        if not self.versions.get(key):
            raise _err("NoSuchKey", op)
        return self.versions[key][-1]

    def put_object(self, Bucket, Key, Body, **kw):
        data = Body if isinstance(Body, bytes) else Body.read()
        v = {"VersionId": "v%d" % next(_ids), "Data": data, "Key": Key,
             "LastModified": datetime.now(timezone.utc),
             "ContentType": kw.get("ContentType", "application/octet-stream"),
             "Mode": kw.get("ObjectLockMode"), "Until": kw.get("ObjectLockRetainUntilDate"),
             "Hold": kw.get("ObjectLockLegalHoldStatus")}
        self.versions.setdefault(Key, []).append(v)
        return {"VersionId": v["VersionId"]}

    def get_object(self, Bucket, Key, VersionId=None):
        v = self._find(Key, VersionId, "GetObject") if VersionId else self._latest(Key, "GetObject")
        return {"Body": _Body(v["Data"]), "VersionId": v["VersionId"],
                "ContentType": v["ContentType"]}

    def head_object(self, Bucket, Key, VersionId=None):
        v = self._find(Key, VersionId, "HeadObject") if VersionId else self._latest(Key, "HeadObject")
        out = {"ContentLength": len(v["Data"]), "VersionId": v["VersionId"]}
        if v["Mode"]:
            out["ObjectLockMode"], out["ObjectLockRetainUntilDate"] = v["Mode"], v["Until"]
        if v["Hold"]:
            out["ObjectLockLegalHoldStatus"] = v["Hold"]
        return out

    def get_object_legal_hold(self, Bucket, Key, VersionId):
        v = self._find(Key, VersionId, "GetObjectLegalHold")
        if not v["Hold"]:
            raise _err("ObjectLockConfigurationNotFoundError", "GetObjectLegalHold")
        return {"LegalHold": {"Status": v["Hold"]}}

    def put_object_legal_hold(self, Bucket, Key, VersionId, LegalHold):
        self._find(Key, VersionId, "PutObjectLegalHold")["Hold"] = LegalHold["Status"]
        return {}

    def get_object_retention(self, Bucket, Key, VersionId):
        v = self._find(Key, VersionId, "GetObjectRetention")
        if not v["Mode"]:
            raise _err("ObjectLockConfigurationNotFoundError", "GetObjectRetention")
        return {"Retention": {"Mode": v["Mode"], "RetainUntilDate": v["Until"]}}

    def put_object_retention(self, Bucket, Key, VersionId, Retention):
        v = self._find(Key, VersionId, "PutObjectRetention")
        v["Mode"], v["Until"] = Retention["Mode"], Retention["RetainUntilDate"]
        return {}

    def get_object_lock_configuration(self, Bucket):
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}

    def _list(self, Bucket, Prefix="", StartAfter=None, **_):
        keys = sorted(k for k, vs in self.versions.items() if k.startswith(Prefix) and vs)
        if StartAfter:
            keys = [k for k in keys if k > StartAfter]
        return {"Contents": [{"Key": k, "Size": len(self.versions[k][-1]["Data"]),
                              "LastModified": self.versions[k][-1]["LastModified"]} for k in keys]}

    def _list_versions(self, Bucket, Prefix=""):
        return {"Versions": [{"Key": k, "VersionId": v["VersionId"], "Size": len(v["Data"]),
                              "LastModified": v["LastModified"]}
                             for k, vs in sorted(self.versions.items()) if k.startswith(Prefix)
                             for v in vs]}

    def get_paginator(self, name):
        return _Pager({"list_objects_v2": self._list,
                       "list_object_versions": self._list_versions}[name])

    def sha(self, key):
        return hashlib.sha256(self.versions[key][-1]["Data"]).hexdigest()
