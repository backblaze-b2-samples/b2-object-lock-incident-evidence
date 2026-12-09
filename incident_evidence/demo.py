"""The end-to-end flow behind `make demo` and the real-B2 test.

Governance mode, 2-minute retention and a legal hold that is always released. Compliance
mode is never used here: the client refuses it unless explicitly confirmed.
"""
import os
import secrets
from datetime import datetime, timedelta, timezone

from botocore.awsrequest import AWSRequest

from . import evidence, naming, report, storage
from .errors import EvidenceError, IntegrityError, SafetyRefusal, error_code
from .local_state import Ledger, local_path

REPO = "b2-object-lock-incident-evidence"
INCIDENT = "INC-20261201-robot-07"
ROBOT = "robot-07"
WINDOW = ("2026-12-01T10:15:25Z", "2026-12-01T10:15:55Z")
MODEL = ("pick-policy", "1.4.0")
RETAIN_FOR = timedelta(minutes=2)
EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")


def new_nonce():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def demo_prefix(nonce):
    naming.check_id(nonce, "nonce")
    return "create-sample/%s/%s/" % (REPO, nonce)


def bypass_check():
    """Show the client's safety check refusing the governance bypass header.

    The probe is a local request object handed straight to storage.safety_check, the same
    hook every client runs before sending; no bypass request is ever built for B2."""
    probe = AWSRequest(method="DELETE", url="https://b2.invalid/object?versionId=probe",
                       headers={storage.BYPASS_HEADER: "true"})
    try:
        storage.safety_check(probe)
    except SafetyRefusal:
        return "refused by the CLI's safety check (no bypass request is ever sent)"
    return "NOT REFUSED"


def refusal_checks(cfg, client, prefix, entry, progress):
    """Try to delete, shorten and overwrite one sealed version; every attempt must fail."""
    key, vid = prefix + entry["key"], entry["version_id"]
    out = {}
    progress.say("Checking that Object Lock refuses changes to %s ..." % entry["key"])
    try:
        client.delete_object(Bucket=cfg.bucket, Key=key, VersionId=vid)
        out["delete_locked_version"] = "NOT REFUSED"
    except Exception as e:
        out["delete_locked_version"] = "refused (%s)" % (error_code(e) or type(e).__name__)
    try:
        client.put_object_retention(
            Bucket=cfg.bucket, Key=key, VersionId=vid,
            Retention={"Mode": "GOVERNANCE",
                       "RetainUntilDate": datetime.now(timezone.utc) + timedelta(seconds=40)})
        out["shorten_retention"] = "NOT REFUSED"
    except Exception as e:
        out["shorten_retention"] = "refused (%s)" % (error_code(e) or type(e).__name__)
    out["bypass_governance"] = bypass_check()
    tampered = b"tampered copy written by the demo to show an overwrite cannot replace it\n"
    new_vid = storage.put_bytes(client, cfg.bucket, key, tampered, "text/plain")
    Ledger(cfg.bucket, prefix).record("put", key, new_vid, retain_until=None, legal_hold=False)
    _, size, sha, *_ = storage.download_spooled(client, cfg.bucket, key, vid)
    intact = size == entry["size"] and sha == entry["sha256"]
    out["overwrite"] = ("new version created; sealed version unchanged (sha256 matches)"
                        if intact and new_vid != vid else "SEALED VERSION CHANGED")
    for name, value in out.items():
        progress.say("  %-22s %s" % (name, value))
    return out


def run(cfg, nonce, progress, examples_dir=EXAMPLES, log_client=None):
    prefix = demo_prefix(nonce)
    client = storage.evidence_client(cfg)          # compliance mode stays refused
    log_client = log_client or storage.log_client(cfg)
    results = {"nonce": nonce, "prefix": prefix, "incident": INCIDENT}
    progress.say("Demo run %s under %s (about 1 minute: upload 22 small files, seal, "
                 "check, read back, report)" % (nonce, prefix))
    results["staged"] = evidence.stage_examples(cfg, client, prefix, examples_dir, progress)
    start, end = (naming.parse_time(t, "window") for t in WINDOW)
    receipt = evidence.seal(cfg, client, prefix, INCIDENT, ROBOT, start, end, *MODEL,
                            mode="governance", retain_for=RETAIN_FOR, legal_hold=True,
                            progress=progress)
    manifest = receipt["manifest"]
    results["sealed"] = manifest["objects"]
    results["manifest_sha256"] = receipt["manifest_sha256"]
    results["retain_until"] = manifest["lock"]["retain_until"]
    clip = next(o for o in manifest["objects"] if o["role"] == "clip")
    results["checks"] = refusal_checks(cfg, client, prefix, clip, progress)
    results["hold_released"], _ = evidence.hold(cfg, client, prefix, INCIDENT, False, progress)
    out_dir = os.path.dirname(local_path("downloads", nonce, ".keep"))
    results["read"] = evidence.read(cfg, client, prefix, INCIDENT, out_dir, progress)
    rep = report.build(cfg, client, log_client, prefix, INCIDENT, redact=True,
                       progress=progress)
    results["report"] = rep
    failed = [k for k, v in results["checks"].items() if "NOT" in v or "CHANGED" in v]
    if failed:
        raise IntegrityError("Object Lock checks failed: %s" % ", ".join(failed))
    return results


def render(results):
    lines = [report.summary(results["report"]), "", "Object Lock checks on a sealed clip:"]
    for name, value in results["checks"].items():
        lines.append("  %-22s %s" % (name, value))
    read = results["read"]
    ok = sum(1 for o in read["objects"] if o["verified"])
    lines += ["Read back through the CLI: %d of %d objects match the manifest (size and sha256)"
              % (ok, len(read["objects"])),
              "Legal hold released on %d version(s); retention (governance) until %s"
              % (results["hold_released"], results["retain_until"]),
              "",
              "Next:",
              "  make audit NONCE=%s     # after access logs arrive (usually within hours)"
              % results["nonce"],
              "  make cleanup NONCE=%s   # after %s, or add WAIT=1 to wait"
              % (results["nonce"], results["retain_until"])]
    return "\n".join(lines)


__all__ = ["run", "render", "new_nonce", "demo_prefix", "EvidenceError"]
