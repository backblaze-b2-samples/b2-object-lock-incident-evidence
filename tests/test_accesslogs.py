import os

from incident_evidence import accesslogs, report

EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples",
                       "access-log-sample.txt")
P = "demo/"
INC = "demo/incidents/INC-1/"


def records():
    with open(EXAMPLE, encoding="utf-8") as f:
        return accesslogs.parse(f.read())


def test_parses_both_documented_operation_spellings():
    recs = records()
    ops = {r["operation"] for r in recs}
    assert {"REST.GET.OBJECT", "REST.S3_GET_OBJECT"} <= ops
    assert all(r["op"] for r in recs)
    assert accesslogs.normalize_operation("REST.GET.OBJECT") == "GET_OBJECT"
    assert accesslogs.normalize_operation("REST.S3_GET_OBJECT") == "GET_OBJECT"
    assert accesslogs.normalize_operation("REST.PUT.OBJECT") == "PUT_OBJECT"


def test_fields_quoted_bracketed_and_encoded():
    r = records()[0]
    assert r["bucket"] == "example-evidence-bucket"
    assert r["time"].isoformat() == "2026-12-01T11:02:07+00:00"
    assert r["request_uri"].startswith("GET /")
    assert r["http_status"] == 200
    enc = [x for x in records() if x["key"] and " " in x["key"]]
    assert enc and enc[0]["key"].endswith("note with space.json")


def test_malformed_lines_are_skipped():
    assert accesslogs.parse("garbage\n\n[not a record]\n") == []


def test_matching_reads_filters_dedupes_and_redacts():
    recs = records()
    keys = {INC + "manifest.json", "demo/releases/ds/v3/train-00000.jsonl"}
    reads = accesslogs.matching_reads(recs, "example-evidence-bucket", keys, INC)
    got = [(r["operation"], r["key"]) for r in reads]
    # PUTs, another bucket, unrelated keys and the duplicated record are left out
    assert ("GET_OBJECT", INC + "manifest.json") in got
    assert ("GET_OBJECT", "demo/releases/ds/v3/train-00000.jsonl") in got
    assert all(op.startswith("GET") for op, _ in got)
    assert len(got) == len(set((r["time"], r["key"]) for r in reads))
    text = repr(reads)
    assert "identity:applicationKey" not in text and "203.0.113." not in text
    assert all(r["requester"].startswith("requester-") or r["requester"] == "anonymous"
               for r in reads)
    full = accesslogs.matching_reads(recs, "example-evidence-bucket", keys, INC,
                                     keep_identities=True)
    assert any(r.get("remote_ip") for r in full)


def test_log_key_time_and_start_after():
    t = accesslogs.log_key_time("access-logs/2026-12-09-15-04-05-ABCDEF0123")
    assert t.isoformat() == "2026-12-09T15:04:05+00:00"
    assert accesslogs.start_after("access-logs/", t) == "access-logs/2026-12-09-14-49-05"


def fake_report(reads, newest):
    return {"logged_reads": {"status": "checked", "reads": reads, "newest_log_delivered": newest}}


def test_audit_reads_found_pending_missing(monkeypatch):
    receipt = {"reads": [{"key": INC + "a.avi", "at": "2026-12-09T14:30:00Z"}]}
    monkeypatch.setattr(report, "load_receipt", lambda p, i: receipt)
    hit = [{"key": INC + "a.avi", "time": "2026-12-09T14:30:01Z"}]
    assert report.audit_reads(fake_report(hit, "2026-12-09T15:00:00Z"), P, "INC-1")[0] == "found"
    assert report.audit_reads(fake_report([], None), P, "INC-1")[0] == "pending"
    assert report.audit_reads(fake_report([], "2026-12-09T14:10:00Z"), P, "INC-1")[0] == "pending"
    # logs delivered just after the read can still lack it: records arrive in batches
    assert report.audit_reads(fake_report([], "2026-12-09T14:31:00Z"), P, "INC-1")[0] == "pending"
    assert report.audit_reads(fake_report([], "2026-12-09T18:00:00Z"), P, "INC-1")[0] == "missing"
