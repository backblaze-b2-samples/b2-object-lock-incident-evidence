import os
from datetime import datetime, timedelta, timezone

import pytest

from incident_evidence import config, naming
from incident_evidence.errors import ConfigError

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")


def t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def example_objects():
    d = os.path.join(EXAMPLES, "fleet", "robot-07", "2026-12-01")
    return [{"Key": "fleet/robot-07/2026-12-01/" + n, "Size": 1} for n in sorted(os.listdir(d))]


def test_window_selects_overlapping_segments_only():
    chosen, unnamed = naming.select_segments(example_objects(), "2026-12-01",
                                             t("2026-12-01T10:15:25Z"), t("2026-12-01T10:15:55Z"))
    names = [c["Key"].rsplit("/", 1)[-1] for c in chosen]
    assert unnamed == 0
    assert len(names) == 8
    assert {n.split("_")[1].split(".")[0] for n in names} == {
        "101520-101530", "101530-101540", "101540-101550", "101550-101600"}
    assert {c["kind"] for c in chosen} == {"clip", "telemetry"}


def test_window_boundaries_are_half_open():
    chosen, _ = naming.select_segments(example_objects(), "2026-12-01",
                                       t("2026-12-01T10:15:10Z"), t("2026-12-01T10:15:20Z"))
    assert {c["Key"].rsplit("_", 1)[1][:13] for c in chosen} == {"101510-101520"}


def test_segment_crossing_midnight_and_bad_names():
    start, end, _, kind = naming.segment_range("cam_235955-000005.mp4", "2026-12-01")
    assert end - start == timedelta(seconds=10) and kind == "clip"
    assert naming.segment_range("notes.txt", "2026-12-01") is None
    assert naming.segment_range("cam_256000-256010.avi", "2026-12-01") is None


def test_ids_prefix_model_and_duration_validation():
    assert naming.check_id("INC-1", "x") == "INC-1"
    for bad in ("", "../x", "a/b", "-lead", "x" * 65):
        with pytest.raises(ConfigError):
            naming.check_id(bad, "x")
    assert naming.check_prefix("demo/run-1/") == "demo/run-1/"
    for bad in ("/abs/", "no-slash", "a/../b/", "a//b/"):
        with pytest.raises(ConfigError):
            naming.check_prefix(bad)
    assert naming.parse_model("pick-policy/1.4.0") == ("pick-policy", "1.4.0")
    with pytest.raises(ConfigError):
        naming.parse_model("pick-policy")
    assert naming.parse_dataset("pick-dataset/v3") == ("pick-dataset", "v3")
    with pytest.raises(ConfigError):
        naming.parse_dataset("pick-dataset/3")
    assert naming.parse_duration("2m") == timedelta(minutes=2)
    for bad in ("2", "5s", "two minutes"):
        with pytest.raises(ConfigError):
            naming.parse_duration(bad)
    with pytest.raises(ConfigError, match="time zone"):
        naming.parse_time("2026-12-01T10:15:00", "--start")
    assert naming.parse_time("2026-12-01T12:15:00+02:00", "--start") == t("2026-12-01T10:15:00Z")


def test_key_layout():
    assert naming.manifest_key("p/", "INC-1") == "p/incidents/INC-1/manifest.json"
    assert naming.report_key("p/", "INC-1", "r") == "p/reports/incidents/INC-1/r.json"
    assert naming.release_prefix("", "ds", "v3") == "releases/ds/v3/"
    assert naming.model_prefix("", "m", "1.0") == "models/m/1.0/"


GOOD = {"B2_APPLICATION_KEY_ID": "id-value", "B2_APPLICATION_KEY": "secret-value-123",
        "B2_BUCKET_NAME": "bucket", "B2_REGION": "xx-test-001"}


def test_config_ok_and_repr_hides_secrets():
    cfg = config.from_env(dict(GOOD))
    assert cfg.endpoint == "https://s3.xx-test-001.backblazeb2.com"
    assert "secret-value-123" not in repr(cfg) and "id-value" not in repr(cfg)


def test_config_errors_name_variables_not_values():
    env = dict(GOOD)
    del env["B2_APPLICATION_KEY"]
    with pytest.raises(ConfigError) as e:
        config.from_env(env)
    assert "B2_APPLICATION_KEY" in str(e.value) and "id-value" not in str(e.value)
    with pytest.raises(ConfigError, match="placeholder"):
        config.from_env(dict(GOOD, B2_BUCKET_NAME="your-object-lock-bucket"))
    with pytest.raises(ConfigError, match="B2_REGION"):
        config.from_env(dict(GOOD, B2_REGION="https://s3.xx-test-001.backblazeb2.com"))
    with pytest.raises(ConfigError, match="both"):
        config.from_env(dict(GOOD, B2_LOG_APPLICATION_KEY_ID="log-id"))
