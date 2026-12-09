"""Configuration from the environment (or a local .env file), standard B2_* names only."""
import os
import re
from dataclasses import dataclass

from .errors import ConfigError

REGION_RE = re.compile(r"^[a-z]{2}-[a-z]+-[0-9]{3}$")
PLACEHOLDER_RE = re.compile(r"^(your-|<|\[)", re.I)


def load_dotenv(path=".env"):
    """Load KEY=VALUE lines into os.environ without overriding variables already set."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip().strip('"').strip("'")
        if name and name not in os.environ:
            os.environ[name] = value


@dataclass(frozen=True)
class Config:
    key_id: str
    key: str
    bucket: str
    region: str
    log_bucket: str | None
    log_key_id: str | None
    log_key: str | None

    @property
    def endpoint(self):
        return "https://s3.%s.backblazeb2.com" % self.region

    def __repr__(self):  # never show the key material
        return "Config(bucket=<set>, region=%s, log_bucket=%s)" % (
            self.region, "<set>" if self.log_bucket else None)


def _get(env, name):
    value = (env.get(name) or "").strip()
    if value and PLACEHOLDER_RE.match(value):
        raise ConfigError("%s still holds the placeholder from .env.example; set a real value, "
                          "or remove or comment out the line if the setting is optional" % name)
    return value or None


def from_env(env=None):
    env = os.environ if env is None else env
    values = {n: _get(env, n) for n in (
        "B2_APPLICATION_KEY_ID", "B2_APPLICATION_KEY", "B2_BUCKET_NAME", "B2_REGION",
        "B2_LOG_BUCKET_NAME", "B2_LOG_APPLICATION_KEY_ID", "B2_LOG_APPLICATION_KEY")}
    missing = [n for n in ("B2_APPLICATION_KEY_ID", "B2_APPLICATION_KEY", "B2_BUCKET_NAME",
                           "B2_REGION") if not values[n]]
    if missing:
        raise ConfigError("missing %s; copy .env.example to .env and fill it in"
                          % ", ".join(missing))
    if not REGION_RE.match(values["B2_REGION"]):
        raise ConfigError("B2_REGION must be the region slug from your bucket's S3 endpoint "
                          "(s3.<region>.backblazeb2.com), three parts like xx-name-000")
    log_id, log_key = values["B2_LOG_APPLICATION_KEY_ID"], values["B2_LOG_APPLICATION_KEY"]
    if bool(log_id) != bool(log_key):
        raise ConfigError("set both B2_LOG_APPLICATION_KEY_ID and B2_LOG_APPLICATION_KEY, or "
                          "neither (then the main key reads the logs)")
    return Config(values["B2_APPLICATION_KEY_ID"], values["B2_APPLICATION_KEY"],
                  values["B2_BUCKET_NAME"], values["B2_REGION"], values["B2_LOG_BUCKET_NAME"],
                  log_id, log_key)
