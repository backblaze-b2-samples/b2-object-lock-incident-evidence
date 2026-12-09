"""Key layout, argument validation and incident-window selection (pure functions)."""
import re
from datetime import datetime, timedelta, timezone

from .errors import ConfigError

SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SEGMENT = re.compile(r"^(?P<stream>[A-Za-z0-9-]+)_(?P<start>\d{6})-(?P<end>\d{6})\.(?P<ext>\w+)$")
TELEMETRY_EXT = {"jsonl", "json", "csv", "parquet", "mcap", "bag"}
CLIP_EXT = {"avi", "mp4", "mov", "mkv", "webm", "h264", "h265"}
DURATION = re.compile(r"^(\d+)([smhd])$")


def check_id(value, what):
    if not SAFE_ID.match(value or ""):
        raise ConfigError("%s must be 1-64 letters, digits, '.', '_' or '-' and start with a "
                          "letter or digit" % what)
    return value


def check_prefix(prefix):
    prefix = prefix or ""
    if prefix and (prefix.startswith("/") or not prefix.endswith("/") or ".." in prefix.split("/")
                   or "//" in prefix):
        raise ConfigError("--prefix must be empty or a relative path ending in '/', for "
                          "example demo/run-1/")
    return prefix


def parse_model(value):
    parts = (value or "").split("/")
    if len(parts) != 2:
        raise ConfigError("--model must be NAME/VERSION, for example pick-policy/1.4.0")
    return check_id(parts[0], "model name"), check_id(parts[1], "model version")


def parse_dataset(value):
    parts = (value or "").split("/")
    if len(parts) != 2 or not re.match(r"^v\d+$", parts[1]):
        raise ConfigError("--dataset must be NAME/vN, for example pick-dataset/v3")
    return check_id(parts[0], "dataset name"), parts[1]


def parse_time(value, what):
    try:
        t = datetime.fromisoformat(value.strip().replace("z", "Z"))
    except (AttributeError, ValueError):
        raise ConfigError("%s must be an ISO 8601 time, for example 2026-12-01T10:15:25Z"
                          % what) from None
    if t.tzinfo is None:
        raise ConfigError("%s needs a time zone, for example 2026-12-01T10:15:25Z" % what)
    return t.astimezone(timezone.utc)


def parse_duration(value):
    m = DURATION.match((value or "").strip())
    if not m:
        raise ConfigError("--retain-for must look like 2m, 12h or 30d")
    n, unit = int(m.group(1)), m.group(2)
    delta = timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})
    if delta < timedelta(seconds=30):
        raise ConfigError("--retain-for must be at least 30s")
    return delta


def iso(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fleet_prefix(prefix, robot, day):
    return "%sfleet/%s/%s/" % (prefix, robot, day)


def incident_prefix(prefix, incident):
    return "%sincidents/%s/" % (prefix, incident)


def manifest_key(prefix, incident):
    return incident_prefix(prefix, incident) + "manifest.json"


def release_prefix(prefix, dataset, release):
    return "%sreleases/%s/%s/" % (prefix, dataset, release)


def model_prefix(prefix, model, version):
    return "%smodels/%s/%s/" % (prefix, model, version)


def report_key(prefix, incident, run_id):
    return "%sreports/incidents/%s/%s.json" % (prefix, incident, run_id)


def days_between(start, end):
    day, out = start.date(), []
    while day <= end.date():
        out.append(day.isoformat())
        day += timedelta(days=1)
    return out


def segment_range(name, day):
    """(start, end, stream, kind) for `<stream>_HHMMSS-HHMMSS.<ext>`, or None."""
    m = SEGMENT.match(name)
    if not m:
        return None
    base = datetime.fromisoformat(day + "T00:00:00+00:00")

    def at(hms):
        h, mi, s = int(hms[:2]), int(hms[2:4]), int(hms[4:])
        if h > 23 or mi > 59 or s > 59:
            raise ValueError
        return base + timedelta(hours=h, minutes=mi, seconds=s)
    try:
        start, end = at(m.group("start")), at(m.group("end"))
    except ValueError:
        return None
    if end <= start:
        end += timedelta(days=1)
    ext = m.group("ext").lower()
    kind = "clip" if ext in CLIP_EXT else "telemetry" if ext in TELEMETRY_EXT else "other"
    return start, end, m.group("stream"), kind


def select_segments(objects, day, window_start, window_end):
    """Objects whose time range overlaps [window_start, window_end). Returns (chosen, unnamed)."""
    chosen, unnamed = [], 0
    for obj in objects:
        name = obj["Key"].rsplit("/", 1)[-1]
        rng = segment_range(name, day)
        if rng is None:
            unnamed += 1
            continue
        start, end, stream, kind = rng
        if start < window_end and end > window_start:
            chosen.append(dict(obj, start=start, end=end, stream=stream, kind=kind))
    return chosen, unnamed
