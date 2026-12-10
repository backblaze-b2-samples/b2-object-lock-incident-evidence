import pathlib
import re
from datetime import datetime, timedelta, timezone

import botocore.exceptions
import pytest

from incident_evidence import cleanup, cli, demo, local_state, storage
from incident_evidence.config import Config
from incident_evidence.progress import Progress

CFG = Config("id", "secret", "bucket", "xx-test-001", None, None, None)
ROOT = pathlib.Path(__file__).resolve().parent.parent


class FakeClient:
    def __init__(self, deny=()):
        self.deleted, self.holds, self.deny = [], [], set(deny)

    def delete_object(self, **kw):
        assert "BypassGovernanceRetention" not in kw
        if kw["Key"] in self.deny:
            raise botocore.exceptions.ClientError(
                {"Error": {"Code": "AccessDenied"}}, "DeleteObject")
        self.deleted.append((kw["Key"], kw["VersionId"]))

    def put_object_legal_hold(self, **kw):
        self.holds.append((kw["Key"], kw["VersionId"], kw["LegalHold"]["Status"]))


def ledger_with(prefix, entries):
    led = local_state.Ledger(CFG.bucket, prefix)
    for e in entries:
        led.record(**e)
    return led


def test_cleanup_deletes_only_written_versions_after_expiry():
    past = datetime.now(timezone.utc) - timedelta(seconds=5)
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    p = "demo/x/n1/"
    ledger_with(p, [
        dict(op="put", key=p + "a", version_id="v1", retain_until=past, legal_hold=True),
        dict(op="put", key=p + "b", version_id="v2", retain_until=future, legal_hold=False),
        dict(op="lock", key=p + "linked", version_id="v3", retain_until=past, legal_hold=True),
        dict(op="put", key="elsewhere/c", version_id="v4", retain_until=None, legal_hold=False),
    ])
    client = FakeClient()
    res = cleanup.cleanup(CFG, client, p, progress=Progress(quiet=True))
    assert client.deleted == [(p + "a", "v1")]          # not the locked, linked or foreign one
    assert {(k, s) for k, _, s in client.holds} == {(p + "a", "OFF"), (p + "linked", "OFF")}
    assert res["locked"] == 1 and res["deleted"] == 1 and "retry_after" in res
    again = cleanup.cleanup(CFG, client, p, progress=Progress(quiet=True))
    assert again["deleted"] == 0 and again["locked"] == 1   # deleted versions are remembered


def test_cleanup_wait_sleeps_until_retention_passes():
    p = "demo/x/n2/"
    soon = datetime.now(timezone.utc) + timedelta(seconds=2)
    ledger_with(p, [dict(op="put", key=p + "a", version_id="v1", retain_until=soon,
                         legal_hold=False)])
    slept = []

    def fake_sleep(s):
        slept.append(s)
        import time
        time.sleep(min(s, 5))
    client = FakeClient()
    res = cleanup.cleanup(CFG, client, p, wait=True, progress=Progress(quiet=True),
                          sleep=fake_sleep)
    assert slept and res == {"deleted": 1, "locked": 0, "released": 0}


def test_cleanup_reports_refused_delete_as_locked_without_bypass():
    p = "demo/x/n3/"
    ledger_with(p, [dict(op="put", key=p + "a", version_id="v1", retain_until=None,
                         legal_hold=False)])
    res = cleanup.cleanup(CFG, FakeClient(deny={p + "a"}), p, progress=Progress(quiet=True))
    assert res["locked"] == 1 and res["deleted"] == 0


def test_cleanup_refuses_bucket_root():
    with pytest.raises(Exception, match="prefix"):
        cleanup.cleanup(CFG, FakeClient(), "", progress=Progress(quiet=True))


ENV = {"B2_APPLICATION_KEY_ID": "id-value", "B2_APPLICATION_KEY": "very-secret-value",
       "B2_BUCKET_NAME": "bucket", "B2_REGION": "xx-test-001"}


def test_cli_loads_cwd_settings_with_shell_precedence(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("B2_REGION", "xx-shell-002")
    (tmp_path / ".env").write_text("\n".join(f"{name}={value}" for name, value in ENV.items()))
    captured = []
    monkeypatch.setattr(cli, "run", lambda args, progress: captured.append(cli.config.from_env()))

    cli.main(["report", "--incident", "x"])

    assert len(captured) == 1
    assert captured[0].bucket == ENV["B2_BUCKET_NAME"]
    assert captured[0].region == "xx-shell-002"


@pytest.mark.parametrize("prefix", [None, "demo/x/n1/"])
def test_cli_demo_uses_runtime_prefix(monkeypatch, tmp_path, prefix):
    monkeypatch.chdir(tmp_path)
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "examples").mkdir()
    captured = []
    monkeypatch.setattr(demo, "run", lambda cfg, chosen, progress, **kwargs: captured.append(chosen))
    monkeypatch.setattr(demo, "render", lambda results: "")
    args = ["demo"] if prefix is None else ["demo", "--prefix", prefix]

    assert cli.main(args) == 0
    if prefix is None:
        assert re.fullmatch(r"incident-evidence-demo/\d{8}T\d{6}\.\d{6}Z/", captured[0])
    else:
        assert captured == [prefix]


@pytest.mark.parametrize("command", ["demo", "stage-examples"])
def test_sample_commands_explain_missing_bundle(monkeypatch, capsys, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    assert cli.main([command]) == 2
    assert "run from the repository checkout" in capsys.readouterr().err


def test_cli_compliance_needs_confirmation(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    code = cli.main(["seal", "--robot", "r", "--start", "2026-12-01T10:00:00Z", "--end",
                     "2026-12-01T10:01:00Z", "--incident", "i", "--model", "m/1",
                     "--retain-for", "2m", "--mode", "compliance"])
    err = capsys.readouterr().err
    assert code == 8 and "confirm-compliance" in err and "very-secret-value" not in err


def test_cli_missing_config_is_a_distinct_error(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)                       # no .env here
    for k in list(ENV) + ["B2_LOG_BUCKET_NAME"]:
        monkeypatch.delenv(k, raising=False)
    assert cli.main(["--quiet", "report", "--incident", "x"]) == 2
    assert "missing B2_APPLICATION_KEY_ID" in capsys.readouterr().err


def test_cli_unreachable_endpoint_is_a_network_error(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("B2_REGION", "zz-nowhere-999")
    def offline(*args, **kwargs):
        raise botocore.exceptions.EndpointConnectionError(endpoint_url="https://b2.invalid")

    monkeypatch.setattr(storage, "evidence_client", offline)
    code = cli.main(["--quiet", "select", "--robot", "r", "--start", "2026-12-01T10:00:00Z",
                     "--end", "2026-12-01T10:01:00Z"])
    err = capsys.readouterr().err
    assert code == 5 and "network" in err and "very-secret-value" not in err


def test_tests_and_demo_never_use_compliance_mode():
    """The client refuses COMPLIANCE unless enabled, so nothing here may enable it."""
    needles = ("allow_compliance=" + "True", "--confirm-" + "compliance")
    files = list((ROOT / "tests").glob("*.py")) + [ROOT / "incident_evidence" / "demo.py"]
    for f in files:
        text = f.read_text()
        if f.name == "test_cleanup_and_cli.py":
            continue                                   # this file only asserts the refusal
        assert not any(n in text for n in needles), f.name


def test_cleanup_waits_for_retention_set_after_the_write():
    """A staged object later locked in place (linked provenance) is not deleted early."""
    p = "demo/x/n4/"
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    ledger_with(p, [
        dict(op="put", key=p + "releases/r/v1/a", version_id="v1", retain_until=None,
             legal_hold=False),
        dict(op="lock", key=p + "releases/r/v1/a", version_id="v1", retain_until=future,
             legal_hold=False),
    ])
    client = FakeClient()
    res = cleanup.cleanup(CFG, client, p, progress=Progress(quiet=True))
    assert client.deleted == [] and res["locked"] == 1
