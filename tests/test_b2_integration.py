"""Real-B2 test: the full flow on a dedicated Object Lock test bucket, governance mode only.

Skipped without B2 credentials (CI). Writes only under
create-sample/b2-object-lock-incident-evidence/<nonce>/, with NONCE from the environment or
a new one, and at the end waits for the 2-minute retention to expire and deletes exactly
the versions it wrote.
"""
import os

import pytest

from incident_evidence import cleanup, demo, storage
from incident_evidence.local_state import Ledger
from incident_evidence.progress import Progress

pytestmark = pytest.mark.b2


@pytest.fixture(scope="module")
def run(b2_config):
    nonce = os.environ.get("NONCE") or demo.new_nonce()
    progress = Progress()
    results = demo.run(b2_config, nonce, progress)
    yield results
    client = storage.evidence_client(b2_config)
    res = cleanup.cleanup(b2_config, client, results["prefix"], wait=True, progress=progress)
    assert res["locked"] == 0
    left = storage.list_prefix_versions(client, b2_config.bucket, results["prefix"])
    assert left == [], "versions left under the test prefix"


def test_selection_and_provenance(run):
    roles = [o["role"] for o in run["sealed"]]
    assert roles.count("clip") == 4 and roles.count("telemetry") == 4
    assert roles.count("dataset") == 3 and roles.count("model") == 3
    times = {tuple(o["time_range"]) for o in run["sealed"] if "time_range" in o}
    assert min(t[0] for t in times) == "2026-12-01T10:15:20Z"
    assert max(t[1] for t in times) == "2026-12-01T10:16:00Z"
    m = run["report"]["manifest"]["content"]
    assert m["dataset_release"] == {"name": "pick-dataset", "release": "v3",
                                    "prefix": "releases/pick-dataset/v3/"}
    assert m["lock"]["mode"] == "GOVERNANCE" and m["lock"]["legal_hold"] is True


def test_locked_versions_refuse_delete_shorten_and_overwrite(run):
    c = run["checks"]
    assert c["delete_locked_version"] == "refused (AccessDenied)"
    assert c["shorten_retention"] == "refused (AccessDenied)"
    assert c["bypass_governance"] == "refused by the CLI before sending"
    assert c["overwrite"].startswith("new version created; sealed version unchanged")


def test_read_back_matches_manifest(run):
    objs = run["read"]["objects"]
    assert len(objs) == 14 and all(o["verified"] for o in objs)
    sealed = {o["key"]: (o["size"], o["sha256"]) for o in run["sealed"]}
    assert {o["key"]: (o["size"], o["sha256"]) for o in objs} == sealed


def test_report_lock_status_and_released_hold(run):
    rows = run["report"]["objects"]
    assert len(rows) == 15
    assert all(r["present"] and r["mode"] == "GOVERNANCE" for r in rows)
    assert all(r["legal_hold"] == "OFF" for r in rows)
    assert all(r["status"].startswith("locked (governance until") for r in rows)
    extra = run["report"]["unsealed_versions_under_incident"]
    assert len(extra) == 1                              # the demo's overwrite attempt
    assert run["report"]["logged_reads"]["status"] in ("checked", "not checked")


def test_every_write_is_in_the_ledger(run, b2_config):
    led = Ledger(b2_config.bucket, run["prefix"])
    puts = [e for e in led.entries() if e["op"] == "put"]
    # 22 staged + 8 sealed copies + manifest + overwrite attempt + report
    assert len(puts) == 33
    assert all(e["key"].startswith(run["prefix"]) for e in puts)
