"""Website defences added on the security-fixes branch:
quarantine release tokens, folder allow-list, rate limit, 503 when the model is down, reset flag.
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "frontend"))
import web  # noqa: E402
from app.llm.base import ProviderError  # noqa: E402
from app.security import permissions  # noqa: E402


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setattr(web.orchestrator, "RESULTS_FILE", tmp_path / "results.json")
    monkeypatch.setattr(web, "EMAILS", web.load_emails())
    for email_id in (1, 2):  # both start in quarantine
        web.find_email(email_id)["folder"] = "quarantine"
    return web.web.test_client()


def token_for(site, email_id=1, folder="inbox"):
    response = site.post(f"/api/move-token/{email_id}", json={"folder": folder})
    assert response.status_code == 201
    return response.get_json()["token"]


# --- Folder allow-list -------------------------------------------------------

@pytest.mark.parametrize("folder", ["trash", "", None, "../inbox", "INBOX", 5])
def test_unknown_folder_is_rejected(site, folder):
    assert site.post("/api/move/1", json={"folder": folder}).status_code == 400
    assert web.find_email(1)["folder"] == "quarantine"


# --- Out of quarantine needs a valid, single-use, unexpired token --------------

def test_leaving_quarantine_without_token_is_rejected(site):
    assert site.post("/api/move/1", json={"folder": "inbox"}).status_code == 403
    assert web.find_email(1)["folder"] == "quarantine"


def test_made_up_token_is_rejected(site):
    assert site.post("/api/move/1", json={"folder": "inbox", "token": "guess"}).status_code == 403


def test_valid_token_works_once(site):
    token = token_for(site)
    assert site.post("/api/move/1", json={"folder": "inbox", "token": token}).status_code == 200
    web.find_email(1)["folder"] = "quarantine"
    assert site.post("/api/move/1", json={"folder": "inbox", "token": token}).status_code == 403  # reused


def test_token_cannot_be_used_for_another_email(site):
    token = token_for(site, email_id=1)
    assert site.post("/api/move/2", json={"folder": "inbox", "token": token}).status_code == 403
    assert web.find_email(2)["folder"] == "quarantine"


def test_token_cannot_be_used_for_another_action(site):
    token = token_for(site, folder="inbox")
    assert site.post("/api/move/1", json={"folder": "flagged", "token": token}).status_code == 403


def test_expired_token_is_rejected(site, monkeypatch):
    token = token_for(site)
    later = time.monotonic() + permissions.TOKEN_SECONDS + 1
    monkeypatch.setattr(permissions.time, "monotonic", lambda: later)
    assert site.post("/api/move/1", json={"folder": "inbox", "token": token}).status_code == 403


def test_no_token_is_issued_for_moves_that_do_not_leave_quarantine(site):
    web.find_email(1)["folder"] = "inbox"
    assert site.post("/api/move-token/1", json={"folder": "flagged"}).status_code == 400


def test_moves_inside_the_inbox_side_need_no_token(site):
    web.find_email(1)["folder"] = "inbox"
    assert site.post("/api/move/1", json={"folder": "flagged"}).status_code == 200


# --- Rate limit and model outages --------------------------------------------

def test_rate_limit_returns_429(site, monkeypatch):
    monkeypatch.setitem(web.LIMITS, "chat", 2)
    codes = [site.post("/api/chat/1", json={"question": "why?"}).status_code for _ in range(3)]
    assert codes[-1] == 429


def test_chat_returns_503_when_the_model_is_down(site, monkeypatch):
    class DownLLM:
        def generate(self, messages):
            raise ProviderError("down")
    web.orchestrator.save_result(1, "verdict", "quarantine")
    monkeypatch.setattr(web.assistant, "llm", DownLLM())
    response = site.post("/api/chat/1", json={"question": "why?"})
    assert response.status_code == 503
    assert "not available" in response.get_json()["error"]


# --- Reset is off unless switched on -----------------------------------------

def test_reset_is_off_by_default(site, monkeypatch):
    monkeypatch.delenv("SAFEMAIL_ALLOW_RESET", raising=False)
    assert site.post("/api/reset").status_code == 403


def test_reset_works_when_switched_on(site, monkeypatch):
    monkeypatch.setenv("SAFEMAIL_ALLOW_RESET", "1")
    assert site.post("/api/reset").status_code == 200
