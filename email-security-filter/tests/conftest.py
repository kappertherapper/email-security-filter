"""Shared test setup.

- Tests write to a temporary audit log, never to the real data/audit.log.
- The website's test client sends a test access key, like a logged-in browser would.
  Tests that check what happens WITHOUT the key use their own plain client.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))  # project root: 'app' imports no matter how pytest starts

import pytest
from flask.testing import FlaskClient

from app.security import audit_log

TEST_KEY = "test-access-key"


class ClientWithKey(FlaskClient):
    def open(self, *args, **kwargs):
        kwargs.setdefault("headers", {}).setdefault("X-Access-Key", TEST_KEY)
        return super().open(*args, **kwargs)


@pytest.fixture(autouse=True)
def temporary_audit_log(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "LOG_FILE", tmp_path / "audit.log")
    return tmp_path / "audit.log"


@pytest.fixture(autouse=True)
def isolated_cases_file(tmp_path, monkeypatch):
    """Test runs never read or write the real data/cases.json memory."""
    from app.agents.content_analysis import content_agent
    monkeypatch.setattr(content_agent, "CASES_FILE", tmp_path / "cases.json")


@pytest.fixture(autouse=True)
def fresh_rate_limit():
    from app.security import rate_limit
    rate_limit.reset()  # every test starts with a clean rate limit


@pytest.fixture(autouse=True)
def website_access_key(monkeypatch):
    monkeypatch.setenv("SAFEMAIL_ACCESS_KEY", TEST_KEY)
    sys.path.insert(0, str(Path(__file__).parent.parent / "frontend"))
    import web
    monkeypatch.setattr(web.web, "test_client_class", ClientWithKey)
