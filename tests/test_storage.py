"""Client configuration and the before-send safety hook, checked on the request that would be sent."""
import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from botocore.awsrequest import AWSResponse

from incident_evidence import storage
from incident_evidence.errors import SafetyRefusal


class _Raw:
    def stream(self, **_):
        yield b""


@pytest.fixture
def wire():
    """A client whose requests are captured instead of sent (after the safety hook ran)."""
    client = storage.make_client("us-west-004", "test-key-id", "test-secret")
    sent = []

    def capture(request, **_):
        sent.append(request)
        return AWSResponse(request.url, 200, {"x-amz-version-id": "v-test", "ETag": '"e"'},
                           _Raw())
    client.meta.events.register("before-send.s3", capture)
    return client, sent


def headers(req):
    return {k.lower(): (v.decode() if isinstance(v, bytes) else v) for k, v in req.headers.items()}


def future():
    return datetime.now(timezone.utc) + timedelta(minutes=2)


def test_client_config_user_agent_and_checksums():
    cfg = storage.client_config()
    assert cfg.user_agent_extra == "b2ai-object-lock-incident-evidence"
    assert cfg.request_checksum_calculation == "when_required"
    assert cfg.response_checksum_validation == "when_required"


def test_endpoint_is_b2_s3_compatible(wire):
    client, _ = wire
    assert client.meta.endpoint_url == "https://s3.us-west-004.backblazeb2.com"


def test_user_agent_is_on_the_wire(wire):
    client, sent = wire
    client.head_object(Bucket="b", Key="k")
    assert "b2ai-object-lock-incident-evidence" in headers(sent[0])["user-agent"]


def test_locked_put_sends_content_md5_and_no_flexible_checksum(wire):
    client, sent = wire
    body = b"sealed clip bytes"
    vid = storage.put_bytes(client, "b", "incidents/x/a.avi", body, mode="governance",
                            retain_until=future(), legal_hold=True)
    assert vid == "v-test"
    h = headers(sent[0])
    assert h["content-md5"] == base64.b64encode(hashlib.md5(body).digest()).decode()
    assert h["x-amz-object-lock-mode"] == "GOVERNANCE"
    assert h["x-amz-object-lock-legal-hold"] == "ON"
    assert "x-amz-object-lock-retain-until-date" in h
    assert not [k for k in h if k.startswith("x-amz-checksum") or k == "x-amz-sdk-checksum-algorithm"]
    assert storage.BYPASS_HEADER not in h


def test_locked_put_without_content_md5_is_refused_before_sending(wire):
    client, sent = wire
    with pytest.raises(SafetyRefusal, match="Content-MD5"):
        client.put_object(Bucket="b", Key="k", Body=b"x", ObjectLockMode="GOVERNANCE",
                          ObjectLockRetainUntilDate=future())
    assert sent == []


def test_governance_bypass_is_never_sent(wire):
    client, sent = wire
    with pytest.raises(SafetyRefusal, match="bypass"):
        client.delete_object(Bucket="b", Key="k", VersionId="v", BypassGovernanceRetention=True)
    with pytest.raises(SafetyRefusal, match="bypass"):
        client.put_object_retention(Bucket="b", Key="k", VersionId="v",
                                    BypassGovernanceRetention=True,
                                    Retention={"Mode": "GOVERNANCE", "RetainUntilDate": future()})
    assert sent == []


def test_no_sample_code_path_sets_the_bypass_flag():
    import pathlib
    root = pathlib.Path(storage.__file__).parent
    flag = "BypassGovernance" + "Retention=True"
    offenders = [p.name for p in root.glob("*.py") if p.name != "demo.py" and flag in p.read_text()]
    assert offenders == []


def test_compliance_mode_refused_unless_confirmed(wire):
    client, sent = wire
    with pytest.raises(SafetyRefusal, match="COMPLIANCE"):
        storage.put_bytes(client, "b", "k", b"x", mode="compliance", retain_until=future())
    with pytest.raises(SafetyRefusal, match="COMPLIANCE"):
        client.put_object_retention(Bucket="b", Key="k", VersionId="v",
                                    Retention={"Mode": "COMPLIANCE", "RetainUntilDate": future()})
    assert sent == []


def test_plain_put_still_sends_content_md5(wire):
    client, sent = wire
    storage.put_bytes(client, "b", "reports/r.json", b"{}", "application/json")
    h = headers(sent[0])
    assert "content-md5" in h and "x-amz-object-lock-mode" not in h


def test_log_client_falls_back_to_main_key():
    from incident_evidence.config import Config
    cfg = Config("main-id", "main-secret", "bucket", "us-west-004", "logs", None, None)
    c = storage.log_client(cfg)
    assert c._request_signer._credentials.access_key == "main-id"
    cfg2 = Config("main-id", "main-secret", "bucket", "us-west-004", "logs", "log-id", "log-secret")
    assert storage.log_client(cfg2)._request_signer._credentials.access_key == "log-id"
