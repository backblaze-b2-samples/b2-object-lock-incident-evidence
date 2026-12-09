"""Parse B2 bucket access logs (AWS server-access-log style) and find reads of given keys.

B2 delivers log objects named `<prefix>YYYY-MM-DD-hh-mm-ss-<UniqueString>` into the log
bucket. Each line is a space-delimited record: bracketed time, quoted request-URI, referer
and user agent. Delivery is best effort: records can arrive hours late, be missing or be
duplicated, so logged reads are evidence of reads, never a complete record.
"""
import hashlib
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

TOKEN = re.compile(r'\[[^\]]*\]|"(?:[^"\\]|\\.)*"|\S+')
LOG_KEY_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2})-[^/]*$")
FIELDS = ("bucket_owner", "bucket", "time", "remote_ip", "requester", "request_id",
          "operation", "key", "request_uri", "http_status", "error_code", "bytes_sent",
          "object_size", "total_time", "turn_around_time", "referer", "user_agent",
          "version_id")


def normalize_operation(op):
    """REST.GET.OBJECT and REST.S3_GET_OBJECT both become GET_OBJECT."""
    op = (op or "").upper()
    if op.startswith("REST."):
        op = op[5:]
    if op.startswith("S3_"):
        op = op[3:]
    return op.replace(".", "_")


def parse_time(text):
    try:
        return datetime.strptime(text.strip("[]"), "%d/%b/%Y:%H:%M:%S %z").astimezone(
            timezone.utc)
    except ValueError:
        return None


def parse_line(line):
    """One record as a dict, or None for a line that is not a log record."""
    tokens = TOKEN.findall(line.strip())
    if len(tokens) < 10:
        return None
    rec = {}
    for name, tok in zip(FIELDS, tokens):
        if tok.startswith('"') and tok.endswith('"') and len(tok) >= 2:
            tok = tok[1:-1]
        rec[name] = None if tok == "-" else tok
    rec["time"] = parse_time(rec.get("time") or "")
    if rec["time"] is None:
        return None
    rec["op"] = normalize_operation(rec.get("operation"))
    key = rec.get("key")
    if key and "%" in key:
        key = unquote(key)
    rec["key"] = key
    try:
        rec["http_status"] = int(rec.get("http_status") or 0)
    except ValueError:
        rec["http_status"] = 0
    return rec


def parse(text):
    return [r for r in (parse_line(x) for x in text.splitlines() if x.strip()) if r]


def pseudonym(value):
    """A stable, non-reversible label for a requester (the key id is never shown)."""
    if not value:
        return "anonymous"
    return "requester-" + hashlib.sha256(value.encode()).hexdigest()[:8]


def is_read(rec):
    return rec["op"] in ("GET_OBJECT", "GET_OBJECT_VERSION") or (
        rec["op"].startswith("GET") and rec["op"].endswith("OBJECT"))


def log_key_time(key, fallback=None):
    m = LOG_KEY_TIME.search(key)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y-%m-%d-%H-%M-%S").replace(
                tzinfo=timezone.utc)
        except ValueError:
            pass
    return fallback


def start_after(log_prefix, since):
    """ListObjectsV2 StartAfter that skips log objects delivered well before `since`."""
    return log_prefix + (since - timedelta(minutes=15)).strftime("%Y-%m-%d-%H-%M-%S")


def matching_reads(records, bucket, keys, key_prefix, keep_identities=False):
    """GET reads (any HTTP status) of the given keys, or any key under key_prefix, in `bucket`.

    Requesters are pseudonymized; the raw key id and remote IP are kept only when
    keep_identities is set."""
    out, seen = [], set()
    for r in records:
        if r.get("bucket") != bucket or not r.get("key") or not is_read(r):
            continue
        if r["key"] not in keys and not r["key"].startswith(key_prefix):
            continue
        dedupe = (r.get("request_id"), r["key"], r["time"])
        if dedupe in seen:
            continue  # best-effort delivery can duplicate records
        seen.add(dedupe)
        item = {"time": r["time"].strftime("%Y-%m-%dT%H:%M:%SZ"), "operation": r["op"],
                "key": r["key"], "http_status": r["http_status"],
                "bytes_sent": None if r.get("bytes_sent") is None else _int(r["bytes_sent"]),
                "requester": pseudonym(r.get("requester"))}
        if keep_identities:
            item["requester_identity"] = r.get("requester")
            item["remote_ip"] = r.get("remote_ip")
        out.append(item)
    return sorted(out, key=lambda x: (x["time"], x["key"]))


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
