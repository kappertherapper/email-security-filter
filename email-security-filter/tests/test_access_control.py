"""Access control: every /api/ route needs the shared access key; the page itself is public.

(There are no user accounts yet, so "someone else's email" is not a separate check:
without the key nobody can read or change any email.)
"""

import sys
from pathlib import Path

import pytest
from flask.testing import FlaskClient

sys.path.insert(0, str(Path(__file__).parent.parent / "frontend"))
import web  # noqa: E402

ROUTES = [
    ("GET", "/api/emails"),
    ("POST", "/api/analyse/1"),
    ("POST", "/api/move/1"),
    ("POST", "/api/move-token/1"),
    ("POST", "/api/chat/1"),
    ("POST", "/api/confirm/1"),
    ("POST", "/api/reset"),
]


def plain_client():
    """A client that does NOT send the test key automatically."""
    return FlaskClient(web.web, use_cookies=False)


@pytest.mark.parametrize("method, path", ROUTES)
def test_request_without_key_is_rejected(method, path):
    assert plain_client().open(path, method=method, json={}).status_code == 401


@pytest.mark.parametrize("method, path", ROUTES)
def test_request_with_wrong_key_is_rejected(method, path):
    response = plain_client().open(path, method=method, json={}, headers={"X-Access-Key": "wrong"})
    assert response.status_code == 401


def test_no_key_configured_means_everything_is_rejected(monkeypatch):
    monkeypatch.delenv("SAFEMAIL_ACCESS_KEY")
    assert plain_client().get("/api/emails", headers={"X-Access-Key": ""}).status_code == 401


def test_right_key_is_accepted():
    assert web.web.test_client().get("/api/emails").status_code == 200


def test_rejected_request_changes_nothing(monkeypatch):
    monkeypatch.setattr(web, "EMAILS", web.load_emails())
    plain_client().post("/api/move/1", json={"folder": "quarantine"})
    assert web.find_email(1)["folder"] == "inbox"


def test_page_and_static_files_are_public():
    assert plain_client().get("/").status_code == 200
    assert plain_client().get("/static/script.js").status_code == 200
