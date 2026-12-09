"""Seal, hold and report against an in-memory bucket that answers like B2 (no credentials)."""
import os
from datetime import timedelta

from fake_s3 import FakeS3

from incident_evidence import evidence, naming, report
from incident_evidence.config import Config
from incident_evidence.progress import Progress

CFG = Config("id", "secret", "bucket", "xx-test-001", None, None, None)
EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")
P = "t/"
Q = Progress(quiet=True)
MODEL = ("pick-policy", "1.4.0")


def t(s):
    return naming.parse_time(s, "t")


def staged():
    s3 = FakeS3()
    evidence.stage_examples(CFG, s3, P, EXAMPLES, Q)
    return s3


def test_hold_off_with_a_retention_only_incident_alongside():
    """Regression: a retention-only incident (no hold, B2 answers
    ObjectLockConfigurationNotFoundError) must not break releasing another incident."""
    s3 = staged()
    evidence.seal(CFG, s3, P, "INC-A", "robot-07", t("2026-12-01T10:16:00Z"),
                  t("2026-12-01T10:16:20Z"), *MODEL, retain_for=timedelta(minutes=2),
                  progress=Q)
    h = evidence.seal(CFG, s3, P, "INC-H", "robot-07", t("2026-12-01T10:15:05Z"),
                      t("2026-12-01T10:15:06Z"), *MODEL, legal_hold=True, progress=Q)
    released, kept = evidence.hold(CFG, s3, P, "INC-H", False, Q)
    assert kept == 0 and released == len(h["manifest"]["objects"]) + 1
    for o in h["manifest"]["objects"]:
        assert s3.get_object_legal_hold(Bucket="b", Key=P + o["key"],
                                        VersionId=o["version_id"])["LegalHold"]["Status"] == "OFF"


def test_hold_off_keeps_holds_shared_with_another_open_incident():
    s3 = staged()
    evidence.seal(CFG, s3, P, "INC-A", "robot-07", t("2026-12-01T10:16:00Z"),
                  t("2026-12-01T10:16:20Z"), *MODEL, legal_hold=True, progress=Q)
    evidence.seal(CFG, s3, P, "INC-B", "robot-07", t("2026-12-01T10:15:00Z"),
                  t("2026-12-01T10:15:10Z"), *MODEL, legal_hold=True, progress=Q)
    released, kept = evidence.hold(CFG, s3, P, "INC-A", False, Q)
    assert kept == 6


def test_report_on_hold_only_incident_fills_manifest_size_and_states():
    s3 = staged()
    evidence.seal(CFG, s3, P, "INC-H", "robot-07", t("2026-12-01T10:15:05Z"),
                  t("2026-12-01T10:15:06Z"), *MODEL, legal_hold=True, progress=Q)
    rep = report.build(CFG, s3, s3, P, "INC-H", progress=Q)
    manifest_row = [r for r in rep["objects"] if r["role"] == "manifest"][0]
    assert manifest_row["size"] and manifest_row["size"] > 100
    assert all(r["status"] == "legal hold ON" for r in rep["objects"])
    assert all(r["mode"] is None and r["legal_hold"] == "ON" for r in rep["objects"])


def _log_line(key, when, rid):
    return ('owner bucket [%s] 203.0.113.5 identity:applicationKey:example-raw-key %s '
            'REST.GET.OBJECT %s "GET /%s HTTP/1.1" 200 - 10 10 1 1 "-" "ua" - - SigV4 - '
            'AuthHeader host TLSv1.3 - -' % (when.strftime("%d/%b/%Y:%H:%M:%S +0000"), rid,
                                             key, key))


def _with_logs(names_and_reads):
    from datetime import datetime, timezone
    s3 = staged()
    rec = evidence.seal(CFG, s3, P, "INC-H", "robot-07", t("2026-12-01T10:15:05Z"),
                        t("2026-12-01T10:15:06Z"), *MODEL, legal_hold=True, progress=Q)
    clip = P + rec["manifest"]["objects"][0]["key"]
    now = datetime.now(timezone.utc)
    for n, (offset_min, rid) in enumerate(names_and_reads):
        when = now + timedelta(minutes=offset_min)
        s3.put_object(Bucket="logs", Key="access-logs/%s-UNIQ%d" % (
            when.strftime("%Y-%m-%d-%H-%M-%S"), n), Body=_log_line(clip, when, rid).encode())
    return s3


def test_report_pseudonymizes_requesters_by_default():
    import json
    cfg = Config("id", "secret", "bucket", "xx-test-001", "logs", None, None)
    s3 = _with_logs([(1, "req-1")])
    rep = report.build(cfg, s3, s3, P, "INC-H", progress=Q, write=False)
    text = json.dumps({k: v for k, v in rep.items() if not k.startswith("_")}, default=str)
    assert len(rep["logged_reads"]["reads"]) == 1
    assert "example-raw-key" not in text and "203.0.113.5" not in text
    raw = report.build(cfg, s3, s3, P, "INC-H", keep_identities=True, progress=Q, write=False)
    assert raw["logged_reads"]["reads"][0]["remote_ip"] == "203.0.113.5"


def test_truncated_log_scan_keeps_the_newest_objects():
    cfg = Config("id", "secret", "bucket", "xx-test-001", "logs", None, None)
    s3 = _with_logs([(1, "req-old"), (2, "req-new")])
    rep = report.build(cfg, s3, s3, P, "INC-H", max_log_files=1, progress=Q, write=False)
    logs = rep["logged_reads"]
    assert logs["truncated"] and logs["log_objects_read"] == 1
    gen = naming.parse_time(rep["generated_at"], "g")
    newest_only = naming.parse_time(logs["reads"][0]["time"], "r") - gen > timedelta(seconds=90)
    assert len(logs["reads"]) == 1 and newest_only     # the +2 min object, not the +1 min one


def test_report_and_read_after_releasing_a_hold_only_incident(tmp_path):
    """Regression: once a hold-only incident's hold is released no manifest version carries
    Object Lock; report and read must still use the original (oldest) version."""
    from incident_evidence import local_state
    s3 = staged()
    evidence.seal(CFG, s3, P, "INC-H", "robot-07", t("2026-12-01T10:15:05Z"),
                  t("2026-12-01T10:15:06Z"), *MODEL, legal_hold=True, progress=Q)
    evidence.hold(CFG, s3, P, "INC-H", False, Q)
    os.remove(local_state.receipt_path(P, "INC-H"))       # as on another machine
    s3.put_object(Bucket="b", Key=P + "incidents/INC-H/manifest.json", Body=b"{}")  # overwrite
    rep = report.build(CFG, s3, s3, P, "INC-H", progress=Q, write=False)
    assert "no longer locked" in rep["manifest"]["source"]
    assert rep["manifest"]["other_versions"] == 1
    assert all(r["status"] == "not locked" for r in rep["objects"])
    res = evidence.read(CFG, s3, P, "INC-H", str(tmp_path), Q)
    assert all(o["verified"] for o in res["objects"])
