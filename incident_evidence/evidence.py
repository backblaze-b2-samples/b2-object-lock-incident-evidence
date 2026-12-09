"""Select, seal, lock, hold and read incident evidence in an Object Lock bucket."""
import hashlib
import json
import os
from datetime import datetime, timezone

from . import naming, storage
from .errors import (ConfigError, EvidenceError, IntegrityError, NotFoundError,
                     PrerequisiteError, error_code, translate)
from .local_state import Ledger, load_receipt, save_receipt
from .progress import human_bytes

MANIFEST_FORMAT = "b2-incident-evidence-manifest/1"


def now():
    return datetime.now(timezone.utc)


def check_object_lock(client, bucket):
    """Fail early when the bucket does not have Object Lock enabled."""
    try:
        conf = client.get_object_lock_configuration(Bucket=bucket)
    except Exception as e:
        code = error_code(e)
        if code == "ObjectLockConfigurationNotFoundError":
            raise PrerequisiteError("B2_BUCKET_NAME does not have Object Lock enabled; enable it "
                                    "on a bucket in the B2 web console (it cannot be added by "
                                    "this CLI) and use that bucket") from None
        if code in ("AccessDenied", "Forbidden"):
            return None  # the key cannot read bucket settings; the locked writes will tell
        raise translate(e, "read the bucket's Object Lock setting") from None
    if conf.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") != "Enabled":
        raise PrerequisiteError("B2_BUCKET_NAME does not have Object Lock enabled")
    return True


def exists(client, bucket, key):
    try:
        client.head_object(Bucket=bucket, Key=key)
        return True
    except Exception as e:
        if error_code(e) in ("404", "NoSuchKey", "NotFound"):
            return False
        raise translate(e, "check %s" % key) from None


def select(client, bucket, prefix, robot, start, end):
    """Clips and telemetry under fleet/<robot>/<date>/ that overlap the window."""
    chosen, unnamed = [], 0
    for day in naming.days_between(start, end):
        objs = storage.list_objects(client, bucket, naming.fleet_prefix(prefix, robot, day))
        c, u = naming.select_segments(objs, day, start, end)
        chosen += c
        unnamed += u
    return sorted(chosen, key=lambda o: (o["start"], o["Key"])), unnamed


def read_json(client, bucket, key):
    spool, size, *_ = storage.download_spooled(client, bucket, key)
    try:
        return json.loads(spool.read().decode("utf-8"))
    except ValueError:
        raise ConfigError("%s is not valid JSON" % key) from None


def resolve_provenance(client, bucket, prefix, model, version, dataset=None):
    """The model artifacts and the dataset release they were trained on."""
    mprefix = naming.model_prefix(prefix, model, version)
    model_objs = storage.list_objects(client, bucket, mprefix)
    if not model_objs:
        raise NotFoundError("no model artifacts under models/%s/%s/" % (model, version))
    if dataset is None:
        training = mprefix + "training.json"
        if not any(o["Key"] == training for o in model_objs):
            raise ConfigError("models/%s/%s/ has no training.json naming its dataset release; "
                              "pass --dataset NAME/vN" % (model, version))
        info = read_json(client, bucket, training)
        try:
            dataset = naming.parse_dataset("%s/%s" % (info["dataset"], info["release"]))
        except (KeyError, TypeError):
            raise ConfigError("training.json needs \"dataset\" and \"release\" fields") from None
    rprefix = naming.release_prefix(prefix, *dataset)
    release_objs = storage.list_objects(client, bucket, rprefix)
    if not release_objs:
        raise NotFoundError("no dataset release under releases/%s/%s/" % dataset)
    return dataset, model_objs, release_objs


def _lock_in_place(client, bucket, key, version_id, mode, retain_until, legal_hold):
    """Retention (never shortened) and/or a legal hold on an existing version."""
    kept_until = None
    if retain_until is not None:
        try:
            cur = client.get_object_retention(Bucket=bucket, Key=key, VersionId=version_id)
            cur_until = cur.get("Retention", {}).get("RetainUntilDate")
        except Exception as e:
            if error_code(e) not in ("NoSuchObjectLockConfiguration", "404", "NoSuchKey",
                                     "InvalidRequest", "ObjectLockConfigurationNotFoundError"):
                raise translate(e, "read retention of %s" % key) from None
            cur_until = None
        if cur_until and cur_until >= retain_until:
            kept_until = cur_until  # already retained at least as long: never shorten
        else:
            try:
                client.put_object_retention(
                    Bucket=bucket, Key=key, VersionId=version_id,
                    Retention={"Mode": mode.upper(), "RetainUntilDate": retain_until})
            except Exception as e:
                raise translate(e, "set retention on %s" % key) from None
            kept_until = retain_until
    if legal_hold:
        set_hold(client, bucket, key, version_id, True)
    return kept_until


def set_hold(client, bucket, key, version_id, on):
    try:
        client.put_object_legal_hold(Bucket=bucket, Key=key, VersionId=version_id,
                                     LegalHold={"Status": "ON" if on else "OFF"})
    except Exception as e:
        raise translate(e, "%s legal hold on %s" % ("place" if on else "release", key)) from None


def seal(cfg, client, prefix, incident, robot, start, end, model, version, mode="governance",
         retain_for=None, retain_until=None, legal_hold=False, dataset=None, progress=None):
    """Copy the window's clips and telemetry, lock them and the provenance, write the manifest."""
    if end <= start:
        raise ConfigError("--end must be after --start")
    if retain_for is None and retain_until is None and not legal_hold:
        raise ConfigError("choose --retain-for, --retain-until and/or --legal-hold; sealed "
                          "evidence must be locked")
    bucket = cfg.bucket
    ledger = Ledger(bucket, prefix)
    check_object_lock(client, bucket)
    mkey = naming.manifest_key(prefix, incident)
    if exists(client, bucket, mkey):
        raise ConfigError("incident %s is already sealed (its manifest exists); use `report` "
                          "or `read`, or pick a new incident id" % incident)
    progress.say("Selecting clips and telemetry for %s between %s and %s ..."
                 % (robot, naming.iso(start), naming.iso(end)))
    chosen, unnamed = select(client, bucket, prefix, robot, start, end)
    if unnamed:
        progress.say("  skipped %d object(s) without <stream>_HHMMSS-HHMMSS in the name"
                     % unnamed)
    if not chosen:
        raise NotFoundError("no clips or telemetry for %s overlap the window" % robot)
    dataset, model_objs, release_objs = resolve_provenance(client, bucket, prefix, model,
                                                           version, dataset)
    linked = [("dataset", o) for o in release_objs] + [("model", o) for o in model_objs]
    total = sum(o["Size"] for o in chosen) + sum(o["Size"] for _, o in linked)
    progress.say("Sealing %d clip/telemetry object(s) and linking %d provenance object(s), "
                 "%s in all" % (len(chosen), len(linked), human_bytes(total)))
    if retain_until is None and retain_for is not None:
        retain_until = now() + retain_for
    if retain_until is not None and retain_until <= now():
        raise ConfigError("--retain-until must be in the future")
    entries = []
    steps = len(chosen) + len(linked) + 1
    ipfx = naming.incident_prefix(prefix, incident)
    for n, obj in enumerate(chosen, 1):
        _check_still_future(retain_until)
        rel = obj["Key"][len(prefix):]                      # fleet/<robot>/<date>/<file>
        dest = ipfx + rel
        spool, size, sha, md5, ctype, src_version = storage.download_spooled(
            client, bucket, obj["Key"])
        meta = {"sha256": sha, "incident": incident}
        vid = storage.put_spooled(client, bucket, dest, spool, size, md5, ctype, meta,
                                  mode if retain_until else None, retain_until, legal_hold)
        ledger.record("put", dest, vid, retain_until=retain_until, legal_hold=legal_hold)
        entries.append({"role": obj["kind"], "key": dest[len(prefix):], "version_id": vid,
                        "size": size, "sha256": sha, "content_type": ctype,
                        "time_range": [naming.iso(obj["start"]), naming.iso(obj["end"])],
                        "source": {"key": rel, "version_id": src_version}})
        progress.step(n, steps, "sealed %s (%s)" % (rel.rsplit("/", 1)[-1], human_bytes(size)))
    for n, (role, obj) in enumerate(linked, len(chosen) + 1):
        spool, size, sha, _, ctype, vid = storage.download_spooled(client, bucket, obj["Key"])
        if not vid:
            raise PrerequisiteError("B2 returned no version id; the bucket needs Object Lock "
                                    "(which turns on versioning)")
        kept = _lock_in_place(client, bucket, obj["Key"], vid, mode, retain_until, legal_hold)
        ledger.record("lock", obj["Key"], vid, retain_until=kept, legal_hold=legal_hold)
        entries.append({"role": role, "key": obj["Key"][len(prefix):], "version_id": vid,
                        "size": size, "sha256": sha, "content_type": ctype,
                        "retain_until": naming.iso(kept) if kept else None})
        progress.step(n, steps, "locked %s %s" % (role, obj["Key"][len(prefix):]))
    manifest = {
        "format": MANIFEST_FORMAT,
        "incident": incident,
        "robot": robot,
        "window": {"start": naming.iso(start), "end": naming.iso(end)},
        "model": {"name": model, "version": version,
                  "prefix": naming.model_prefix("", model, version)},
        "dataset_release": {"name": dataset[0], "release": dataset[1],
                            "prefix": naming.release_prefix("", *dataset)},
        "lock": {"mode": mode.upper() if retain_until else None,
                 "retain_until": naming.iso(retain_until) if retain_until else None,
                 "legal_hold": bool(legal_hold)},
        "sealed_at": naming.iso(now()),
        "objects": entries,
        "note": "Keys are relative to the CLI prefix. Each object is pinned by version id "
                "and SHA-256.",
    }
    body = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    _check_still_future(retain_until)
    mvid = storage.put_bytes(client, bucket, mkey, body, "application/json",
                             {"sha256": hashlib.sha256(body).hexdigest()},
                             mode if retain_until else None, retain_until, legal_hold)
    ledger.record("put", mkey, mvid, retain_until=retain_until, legal_hold=legal_hold)
    progress.step(steps, steps, "wrote manifest.json last (%s)" % human_bytes(len(body)))
    receipt = {"prefix": prefix, "incident": incident, "manifest_key": mkey,
               "manifest_version_id": mvid, "manifest_sha256": hashlib.sha256(body).hexdigest(),
               "manifest": manifest, "reads": []}
    save_receipt(prefix, incident, receipt)
    return receipt


def _check_still_future(retain_until):
    if retain_until is not None and (retain_until - now()).total_seconds() < 5:
        raise ConfigError("the retention date passed while sealing; use a longer --retain-for")


def resolve_manifest(client, bucket, prefix, incident):
    """The sealed manifest version: (manifest dict, version id, sha256, other_versions, source).

    A newer, unlocked manifest.json version (an overwrite) is never trusted: the oldest
    version carrying Object Lock is the sealed one.
    """
    mkey = naming.manifest_key(prefix, incident)
    versions = storage.list_versions(client, bucket, mkey)
    receipt = load_receipt(prefix, incident)
    if not versions:
        if receipt:
            return receipt["manifest"], receipt["manifest_version_id"], \
                receipt["manifest_sha256"], 0, "local receipt (manifest no longer in B2)"
        raise NotFoundError("incident %s has no manifest under %s" % (incident, mkey[len(prefix):]))
    sealed = None
    for v in versions:
        try:
            head = client.head_object(Bucket=bucket, Key=mkey, VersionId=v["VersionId"])
        except Exception as e:
            raise translate(e, "read manifest version") from None
        if head.get("ObjectLockMode") or head.get("ObjectLockLegalHoldStatus") == "ON":
            sealed = v["VersionId"]
            break
    if sealed is None:
        raise IntegrityError("no version of %s carries Object Lock; the record is not sealed"
                             % mkey[len(prefix):])
    spool, size, sha, *_ = storage.download_spooled(client, bucket, mkey, sealed)
    if receipt and receipt.get("manifest_sha256") not in (None, sha):
        raise IntegrityError("the sealed manifest's SHA-256 differs from this machine's seal "
                             "receipt")
    try:
        manifest = json.loads(spool.read().decode("utf-8"))
    except ValueError:
        raise IntegrityError("the sealed manifest is not valid JSON") from None
    return manifest, sealed, sha, len(versions) - 1, "B2"


def shared_holds(client, bucket, prefix, incident):
    """Provenance versions that another open incident (manifest hold ON) still holds.

    Legal holds belong to object versions, not incidents: two incidents linked to the same
    dataset release or model version share those versions, so releasing one incident must
    not release the other's hold.
    """
    keep = {}
    root = prefix + "incidents/"
    for obj in storage.list_objects(client, bucket, root):
        key = obj["Key"]
        other = key[len(root):].split("/", 1)[0]
        if not key.endswith("/manifest.json") or key.count("/") != root.count("/") + 1 \
                or other == incident:
            continue
        try:
            manifest, mvid, *_ = resolve_manifest(client, bucket, prefix, other)
            status = client.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=mvid)
        except EvidenceError:
            continue
        except Exception as e:
            if error_code(e) in ("NoSuchObjectLockConfiguration", "InvalidRequest"):
                continue
            raise translate(e, "read legal hold of incident %s" % other) from None
        if status.get("LegalHold", {}).get("Status") != "ON":
            continue
        for o in manifest.get("objects", []):
            if o.get("role") in ("dataset", "model"):
                keep[(prefix + o["key"], o["version_id"])] = other
    return keep


def hold(cfg, client, prefix, incident, on, progress):
    manifest, mvid, _, _, source = resolve_manifest(client, cfg.bucket, prefix, incident)
    if source != "B2":
        raise NotFoundError("incident %s is no longer in B2" % incident)
    ledger = Ledger(cfg.bucket, prefix)
    targets = [(prefix + o["key"], o["version_id"]) for o in manifest["objects"]]
    targets.append((naming.manifest_key(prefix, incident), mvid))
    kept = {}
    if not on:
        shared = shared_holds(client, cfg.bucket, prefix, incident)
        kept = {t: shared[t] for t in targets if t in shared}
        targets = [t for t in targets if t not in kept]
        if kept:
            progress.say("Keeping the hold on %d shared provenance version(s) that open "
                         "incident(s) %s also hold" % (len(kept), ", ".join(sorted(set(
                             kept.values())))))
    progress.say("%s legal hold on %d object version(s) ..." % ("Placing" if on else "Releasing",
                                                                len(targets)))
    for n, (key, vid) in enumerate(targets, 1):
        set_hold(client, cfg.bucket, key, vid, on)
        ledger.record("hold", key, vid, legal_hold=on)
        progress.step(n, len(targets), "%s %s" % ("ON " if on else "OFF", key[len(prefix):]))
    statuses = []
    for key, vid in targets:
        try:
            r = client.get_object_legal_hold(Bucket=cfg.bucket, Key=key, VersionId=vid)
            statuses.append(r.get("LegalHold", {}).get("Status"))
        except Exception as e:
            raise translate(e, "read legal hold of %s" % key) from None
    want = "ON" if on else "OFF"
    if any(s != want for s in statuses):
        raise IntegrityError("legal hold read back does not match %s on every version" % want)
    return len(targets), len(kept)


def read(cfg, client, prefix, incident, out_dir, progress):
    """Download every sealed version and verify size and SHA-256 against the manifest."""
    manifest, mvid, msha, others, source = resolve_manifest(client, cfg.bucket, prefix, incident)
    if source != "B2":
        raise NotFoundError("incident %s is no longer in B2" % incident)
    objs = manifest["objects"]
    total = sum(o["size"] for o in objs)
    progress.say("Downloading and verifying %d sealed object(s), %s ..."
                 % (len(objs), human_bytes(total)))
    receipt = load_receipt(prefix, incident) or {
        "prefix": prefix, "incident": incident, "manifest_key": naming.manifest_key(prefix, incident),
        "manifest_version_id": mvid, "manifest_sha256": msha, "manifest": manifest, "reads": []}
    results, bad = [], []
    for n, o in enumerate(objs, 1):
        key = prefix + o["key"]
        spool, size, sha, *_ = storage.download_spooled(client, cfg.bucket, key, o["version_id"])
        receipt["reads"].append({"key": key, "at": naming.iso(now())})
        ok = size == o["size"] and sha == o["sha256"]
        if ok:
            dest = os.path.join(out_dir, o["key"])
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            tmp = dest + ".part"
            with open(tmp, "wb") as f:
                while True:
                    buf = spool.read(1024 * 1024)
                    if not buf:
                        break
                    f.write(buf)
            os.replace(tmp, dest)
        else:
            bad.append(o["key"])
        results.append({"key": o["key"], "role": o["role"], "size": size, "sha256": sha,
                        "verified": ok})
        progress.step(n, len(objs), "%s %s" % ("verified" if ok else "MISMATCH", o["key"]))
    save_receipt(prefix, incident, receipt)
    if bad:
        raise IntegrityError("%d object(s) do not match the manifest: %s"
                             % (len(bad), ", ".join(bad[:5])))
    return {"manifest_sha256": msha, "other_manifest_versions": others, "objects": results}


def stage_examples(cfg, client, prefix, examples_dir, progress):
    """Upload the synthetic bundle (fleet/, releases/, models/) under the prefix, unlocked."""
    files = []
    for root, _, names in os.walk(examples_dir):
        for name in sorted(names):
            rel = os.path.relpath(os.path.join(root, name), examples_dir).replace(os.sep, "/")
            if rel.split("/")[0] in ("fleet", "releases", "models"):
                files.append(rel)
    if not files:
        raise ConfigError("no fleet/, releases/ or models/ files under %s" % examples_dir)
    files.sort()
    ledger = Ledger(cfg.bucket, prefix)
    size = sum(os.path.getsize(os.path.join(examples_dir, f)) for f in files)
    progress.say("Uploading the synthetic bundle: %d files, %s ..." % (len(files), human_bytes(size)))
    for n, rel in enumerate(files, 1):
        with open(os.path.join(examples_dir, rel), "rb") as f:
            data = f.read()
        ctype = "video/x-msvideo" if rel.endswith(".avi") else (
            "application/json" if rel.endswith((".json", ".jsonl")) else "application/octet-stream")
        vid = storage.put_bytes(client, cfg.bucket, prefix + rel, data, ctype,
                                {"sha256": hashlib.sha256(data).hexdigest()})
        ledger.record("put", prefix + rel, vid, retain_until=None, legal_hold=False)
        progress.step(n, len(files), "%s (%s)" % (rel, human_bytes(len(data))))
    return len(files)


__all__ = ["seal", "hold", "read", "select", "resolve_manifest", "stage_examples",
           "EvidenceError"]
