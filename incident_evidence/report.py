"""The evidence report: manifest, lock status of every sealed version, logged reads."""
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from . import accesslogs, naming, storage
from .errors import EvidenceError, error_code, translate
from .evidence import resolve_manifest
from .local_state import Ledger, load_receipt, local_path
from .progress import human_bytes

REPORT_FORMAT = "b2-incident-evidence-report/1"
MISSING_AFTER = timedelta(hours=3)


def new_run_id():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def lock_status(client, bucket, key, version_id):
    """Size, retention and legal hold of one version, read back from B2."""
    try:
        head = client.head_object(Bucket=bucket, Key=key, VersionId=version_id)
    except Exception as e:
        if error_code(e) in ("404", "NoSuchKey", "NoSuchVersion", "NotFound"):
            return {"present": False}
        raise translate(e, "read %s" % key) from None
    out = {"present": True, "size": head.get("ContentLength")}
    try:
        r = client.get_object_retention(Bucket=bucket, Key=key, VersionId=version_id)
        ret = r.get("Retention", {})
        out["mode"] = ret.get("Mode")
        out["retain_until"] = ret.get("RetainUntilDate")
    except Exception as e:
        if error_code(e) not in ("NoSuchObjectLockConfiguration", "InvalidRequest",
                                 "ObjectLockConfigurationNotFoundError"):
            raise translate(e, "read retention of %s" % key) from None
        out["mode"], out["retain_until"] = None, None
    try:
        r = client.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version_id)
        out["legal_hold"] = r.get("LegalHold", {}).get("Status")
    except Exception as e:
        if error_code(e) not in ("NoSuchObjectLockConfiguration", "InvalidRequest",
                                 "ObjectLockConfigurationNotFoundError"):
            raise translate(e, "read legal hold of %s" % key) from None
        out["legal_hold"] = None
    return out


def describe(status, at):
    if not status.get("present"):
        return "missing"
    parts = []
    until = status.get("retain_until")
    if until:
        word = "locked" if until > at else "retention expired"
        parts.append("%s (%s until %s)" % (word, (status.get("mode") or "").lower(),
                                            naming.iso(until)))
    if status.get("legal_hold") == "ON":
        parts.append("legal hold ON")
    return ", ".join(parts) or "not locked"


def scan_logs(cfg, client, since, keys, key_prefix, log_prefix, max_files, redact, progress):
    """Read delivered log objects since `since`; return the logged reads and coverage."""
    objs = storage.list_objects(client, cfg.log_bucket, log_prefix,
                                start_after=accesslogs.start_after(log_prefix, since))
    truncated = len(objs) > max_files
    objs = objs[:max_files]
    total = sum(o["Size"] for o in objs)
    progress.say("Reading %d access-log object(s), %s ..." % (len(objs), human_bytes(total)))
    reads, newest, records = [], None, 0
    for n, o in enumerate(objs, 1):
        spool, *_ = storage.download_spooled(client, cfg.log_bucket, o["Key"])
        recs = accesslogs.parse(spool.read().decode("utf-8", errors="replace"))
        records += len(recs)
        reads += accesslogs.matching_reads(recs, cfg.bucket, keys, key_prefix, redact)
        t = accesslogs.log_key_time(o["Key"], o.get("LastModified"))
        newest = max(newest, t) if newest and t else (t or newest)
        if n % 25 == 0 or n == len(objs):
            progress.step(n, len(objs), "log objects read")
    seen, unique = set(), []
    for r in sorted(reads, key=lambda x: (x["time"], x["key"])):
        sig = (r["time"], r["key"], r["operation"], r["requester"])
        if sig not in seen:
            seen.add(sig)
            unique.append(r)
    return {"log_objects_read": len(objs), "records_parsed": records,
            "newest_log_delivered": naming.iso(newest) if newest else None,
            "truncated": truncated, "reads": unique}


def build(cfg, client, log_client, prefix, incident, log_prefix="access-logs/",
          max_log_files=5000, redact=False, progress=None, write=True):
    at = datetime.now(timezone.utc)
    manifest, mvid, msha, other_versions, source = resolve_manifest(client, cfg.bucket, prefix,
                                                                    incident)
    objs = manifest["objects"]
    mkey = naming.manifest_key(prefix, incident)
    progress.say("Reading lock status of %d sealed version(s) ..." % (len(objs) + 1))
    rows = []
    targets = [(o, prefix + o["key"], o["version_id"]) for o in objs]
    targets.append(({"role": "manifest", "key": mkey[len(prefix):], "sha256": msha},
                    mkey, mvid))
    for n, (o, key, vid) in enumerate(targets, 1):
        st = lock_status(client, cfg.bucket, key, vid)
        rows.append({"role": o["role"], "key": o["key"], "sha256": o.get("sha256"),
                     "size": o.get("size"), "version_id": vid, "status": describe(st, at),
                     "mode": st.get("mode"),
                     "retain_until": naming.iso(st["retain_until"]) if st.get("retain_until")
                     else None,
                     "legal_hold": st.get("legal_hold"), "present": st["present"]})
        progress.step(n, len(targets), "%s: %s" % (o["key"], rows[-1]["status"]))
    sealed = {(prefix + o["key"], o["version_id"]) for o in objs} | {(mkey, mvid)}
    ipfx = naming.incident_prefix(prefix, incident)
    extra = [v for v in storage.list_prefix_versions(client, cfg.bucket, ipfx)
             if (v["Key"], v["VersionId"]) not in sealed]
    extra_rows = [{"key": v["Key"][len(prefix):], "size": v["Size"],
                   "written": naming.iso(v["LastModified"]),
                   "note": "not part of the sealed record (overwrite or later upload)"}
                  for v in extra]
    logs = {"status": "not checked",
            "note": "set B2_LOG_BUCKET_NAME to list logged reads from bucket access logs"}
    if cfg.log_bucket:
        since = datetime.fromisoformat(manifest["sealed_at"].replace("Z", "+00:00"))
        keys = {prefix + o["key"] for o in objs} | {mkey}
        try:
            scan = scan_logs(cfg, log_client, since - timedelta(minutes=5), keys, ipfx,
                             log_prefix, max_log_files, redact, progress)
            logs = dict(scan, status="checked", note=(
                "Best effort: B2 delivers access logs within hours, possibly incomplete or "
                "duplicated. Listed reads are evidence of reads, not a complete record."))
        except EvidenceError as e:  # the lock status is still worth reporting
            logs = {"status": "error", "note": "%s error: %s" % (e.label, e)}
    report = {
        "format": REPORT_FORMAT,
        "run_id": new_run_id(),
        "generated_at": naming.iso(at),
        "incident": incident,
        "manifest": {"key": mkey[len(prefix):], "version_id": mvid, "sha256": msha,
                     "source": source, "other_versions": other_versions,
                     "content": manifest},
        "objects": rows,
        "unsealed_versions_under_incident": extra_rows,
        "logged_reads": logs,
    }
    if redact:
        report["redacted"] = "version ids, requester identities and IPs removed"
        report["manifest"]["version_id"] = None
        for r in rows:
            r["version_id"] = None
        for o in report["manifest"]["content"]["objects"]:
            o["version_id"] = None
            if "source" in o:
                o["source"]["version_id"] = None
    body = (json.dumps(report, indent=2, sort_keys=True, default=str) + "\n").encode()
    local = local_path("reports", report["run_id"] + ".json")
    with open(local, "wb") as f:
        f.write(body)
    report["_local_path"] = local
    if write and source == "B2":
        rkey = naming.report_key(prefix, incident, report["run_id"])
        vid = storage.put_bytes(client, cfg.bucket, rkey, body, "application/json")
        Ledger(cfg.bucket, prefix).record("put", rkey, vid, retain_until=None, legal_hold=False)
        report["_b2_key"] = rkey[len(prefix):]
    return report


def summary(report):
    """Human-readable summary for stdout: no version ids, requester ids or IPs."""
    m = report["manifest"]["content"]
    lines = ["Evidence report %s for incident %s" % (report["run_id"], report["incident"]),
             "  robot %s, window %s to %s" % (m["robot"], m["window"]["start"], m["window"]["end"]),
             "  model %s/%s trained on %s/%s" % (m["model"]["name"], m["model"]["version"],
                                               m["dataset_release"]["name"],
                                               m["dataset_release"]["release"]),
             "  manifest sha256 %s (source: %s)" % (report["manifest"]["sha256"],
                                                    report["manifest"]["source"])]
    if report["manifest"]["other_versions"]:
        lines.append("  WARNING: manifest.json has %d other version(s); the sealed one is used"
                     % report["manifest"]["other_versions"])
    ipfx = naming.incident_prefix("", report["incident"])
    lines.append("  sealed versions (%d; incident paths relative to %s):"
                 % (len(report["objects"]), ipfx))
    for r in report["objects"]:
        key = r["key"][len(ipfx):] if r["key"].startswith(ipfx) else r["key"]
        lines.append("    %-9s %-50s %s" % (r["role"], key, r["status"]))
    extra = report["unsealed_versions_under_incident"]
    if extra:
        lines.append("  unsealed versions under the incident prefix (the sealed versions are "
                     "unchanged):")
        for e in extra:
            key = e["key"][len(ipfx):] if e["key"].startswith(ipfx) else e["key"]
            lines.append("    %s (%s bytes, written %s)" % (key, e["size"], e["written"]))
    logs = report["logged_reads"]
    if logs["status"] != "checked":
        lines.append("  logged reads: not checked (%s)" % logs["note"])
    else:
        lines.append("  logged reads (best effort): %d from %d log object(s), newest delivered "
                     "%s" % (len(logs["reads"]), logs["log_objects_read"],
                             logs["newest_log_delivered"] or "none yet"))
        for r in logs["reads"][:50]:
            lines.append("    %s %s %s %s by %s" % (r["time"], r["operation"], r["http_status"],
                                                  r["key"], r["requester"]))
        if len(logs["reads"]) > 50:
            lines.append("    ... %d more in the report file" % (len(logs["reads"]) - 50))
    if report.get("_b2_key"):
        lines.append("  report written to %s" % report["_b2_key"])
    lines.append("  local copy: %s" % os.path.relpath(report["_local_path"]))
    return "\n".join(lines)


def audit_reads(report, prefix, incident):
    """Delayed check: do the logged reads include every read this machine recorded?"""
    receipt = load_receipt(prefix, incident) or {}
    made = receipt.get("reads", [])
    logs = report["logged_reads"]
    if logs["status"] != "checked":
        return "not-checked", made, []
    logged = logs["reads"]
    found, missing = [], []
    for r in made:
        t = datetime.fromisoformat(r["at"].replace("Z", "+00:00"))
        rel = r["key"][len(prefix):] if r["key"].startswith(prefix) else r["key"]
        hit = any((x["key"] == r["key"] or x["key"] == rel)
                  and abs((datetime.fromisoformat(x["time"].replace("Z", "+00:00")) - t)
                          .total_seconds()) <= 300 for x in logged)
        (found if hit else missing).append(r)
    if not made:
        return "nothing-to-check", made, []
    if not missing:
        return "found", found, missing
    newest = logs["newest_log_delivered"]
    last_read = datetime.fromisoformat(max(r["at"] for r in missing).replace("Z", "+00:00"))
    # Records arrive out of order and in batches: call a read missing only once logs keep
    # arriving well past the usual delivery window after it.
    if newest is None or datetime.fromisoformat(newest.replace("Z", "+00:00")) < \
            last_read + MISSING_AFTER:
        return "pending", found, missing
    return "missing", found, missing
