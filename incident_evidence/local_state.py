"""Local, gitignored run state under .local/: the write ledger and seal receipts.

The ledger records every object version this CLI wrote or locked, so `cleanup` deletes
exactly those versions and nothing else. A receipt keeps the sealed manifest's version,
SHA-256 and content, plus the reads this machine made, for the delayed access-log check.
"""
import hashlib
import json
import os
import time

STATE_DIR = os.environ.get("INCIDENT_EVIDENCE_STATE_DIR", ".local")


def slug(prefix):
    return prefix.strip("/").replace("/", "__") or "root"


def bucket_tag(bucket):
    """A fingerprint of the bucket name, so state from one bucket never acts on another."""
    return hashlib.sha256(bucket.encode()).hexdigest()[:12]


def _path(*parts):
    path = os.path.join(STATE_DIR, *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


class Ledger:
    def __init__(self, bucket, prefix):
        self.tag = bucket_tag(bucket)
        self.prefix = prefix
        self.path = _path("ledger", slug(prefix) + ".jsonl")

    def record(self, op, key, version_id, **extra):
        entry = dict(op=op, key=key, version_id=version_id, bucket_tag=self.tag,
                     at=time.time(), **extra)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=str) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def entries(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                e = json.loads(line)
            except ValueError:
                continue  # a line cut by an interrupted run
            if e.get("bucket_tag") == self.tag and str(e.get("key", "")).startswith(self.prefix):
                out.append(e)
        return out


def receipt_path(prefix, incident):
    return _path("receipts", slug(prefix), incident + ".json")


def load_receipt(prefix, incident):
    try:
        with open(receipt_path(prefix, incident), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_receipt(prefix, incident, receipt):
    path = receipt_path(prefix, incident)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True, default=str)
    os.replace(tmp, path)


def local_path(*parts):
    return _path(*parts)
