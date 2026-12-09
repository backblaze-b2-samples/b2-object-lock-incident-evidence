import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from incident_evidence import config  # noqa: E402


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch, request):
    """Unit tests keep local state in a temp dir; real-B2 tests use the repo's .local/."""
    if "b2" not in request.keywords:
        from incident_evidence import local_state
        monkeypatch.setattr(local_state, "STATE_DIR", str(tmp_path / "state"))


@pytest.fixture(scope="session")
def b2_config():
    config.load_dotenv()
    try:
        return config.from_env()
    except Exception as e:  # CI has no credentials: real-B2 tests skip
        pytest.skip("real-B2 tests need B2 credentials (%s)" % e)
