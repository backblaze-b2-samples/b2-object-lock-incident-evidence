"""Remove exactly the object versions this CLI wrote under a prefix, once Object Lock allows.

Cleanup never sends the governance bypass header: a version still under retention is left
in place and reported with the time after which a rerun can delete it. Legal holds this
CLI placed are released first. Versions it only locked in place (linked provenance it did
not write) are never deleted.
"""
import time
from datetime import datetime, timezone

from .errors import ConfigError, NotFoundError, error_code, translate
from .evidence import set_hold
from .local_state import Ledger
from .naming import iso


def _when(value):
    if value in (None, "", "None"):
        return None
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def plan(ledger):
    """Versions to delete (written by this CLI) and versions whose hold to release."""
    written, holds, deleted, until = {}, set(), set(), {}
    for e in ledger.entries():
        k = (e["key"], e["version_id"])
        u = _when(e.get("retain_until"))
        if u and (k not in until or u > until[k]):
            until[k] = u                     # the latest retention recorded for this version
        if e["op"] == "put" and e["version_id"]:
            written[k] = None
        if e.get("legal_hold") and e["version_id"]:
            holds.add(k)
        if e["op"] == "hold" and not e.get("legal_hold"):
            holds.discard(k)
        if e["op"] == "deleted":
            deleted.add(k)
    return ({k: until.get(k) for k in written if k not in deleted},
            {k for k in holds if k not in deleted})


def cleanup(cfg, client, prefix, wait=False, progress=None, sleep=time.sleep):
    if not prefix:
        raise ConfigError("cleanup needs --prefix (the demo or test prefix); it never runs on "
                          "the bucket root")
    ledger = Ledger(cfg.bucket, prefix)
    written, holds = plan(ledger)
    if not written and not holds:
        progress.say("Nothing to clean up under %s" % prefix)
        return {"deleted": 0, "locked": 0, "released": 0}
    released = 0
    for key, vid in sorted(holds):
        try:
            set_hold(client, cfg.bucket, key, vid, False)
            ledger.record("hold", key, vid, legal_hold=False)
            released += 1
        except NotFoundError:  # the version is already gone
            ledger.record("hold", key, vid, legal_hold=False)
    if released:
        progress.say("Released %d legal hold(s)" % released)
    now = datetime.now(timezone.utc)
    latest = max((u for u in written.values() if u), default=None)
    if wait and latest and latest > now:
        secs = int((latest - now).total_seconds()) + 3
        progress.say("Waiting %ds for retention to expire (until %s) ..." % (secs, iso(latest)))
        while secs > 0:
            step = min(15, secs)
            sleep(step)
            secs -= step
            if secs > 0:
                progress.say("  %ds left" % secs)
        now = datetime.now(timezone.utc)
    deleted, locked = 0, []
    items = sorted(written.items())
    progress.say("Deleting %d version(s) this CLI wrote under %s ..." % (len(items), prefix))
    for n, ((key, vid), until) in enumerate(items, 1):
        if until and until > now:
            locked.append((key, until))
            continue
        try:
            client.delete_object(Bucket=cfg.bucket, Key=key, VersionId=vid)
        except Exception as e:
            code = error_code(e)
            if code in ("NoSuchKey", "NoSuchVersion", "404"):
                ledger.record("deleted", key, vid)
                continue
            if code == "AccessDenied":
                locked.append((key, until or now))
                continue
            raise translate(e, "delete a version of %s" % key) from None
        ledger.record("deleted", key, vid)
        deleted += 1
        progress.step(n, len(items), "deleted %s" % key[len(prefix):])
    result = {"deleted": deleted, "locked": len(locked), "released": released}
    if locked:
        after = max(u for _, u in locked)
        result["retry_after"] = iso(after)
        progress.say("%d version(s) are still under Object Lock until %s; rerun cleanup after "
                     "that time (add --wait to wait here)" % (len(locked), iso(after)))
    return result
